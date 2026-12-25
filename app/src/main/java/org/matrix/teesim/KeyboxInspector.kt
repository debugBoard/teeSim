package org.matrix.teesim

import java.io.ByteArrayInputStream
import java.io.File
import java.io.StringReader
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PrivateKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPrivateKeySpec
import java.security.spec.RSAPrivateCrtKeySpec
import java.util.Base64
import javax.xml.parsers.DocumentBuilderFactory
import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.x9.ECNamedCurveTable
import org.json.JSONArray
import org.json.JSONObject
import org.w3c.dom.Element
import org.xml.sax.InputSource

/**
 * Parses a keybox.xml for the WebUI's keybox inspector. For each `<Key algorithm>` block it decodes
 * the certificate chain and reports the fields that let a user spot a bad keybox — subject/issuer,
 * validity (with expiry), key type and size, and whether the chain links up — plus whether a
 * private key is present. Read-only: the private key material is never returned, only that it
 * exists.
 *
 * It also runs the checks that decide whether a keybox would pass Play Integrity / hardware
 * attestation: each cert's signature is verified against its parent, [RootPublicKey] classifies the
 * root the chain terminates in (Google, AOSP software, Knox, or unknown), and every serial is
 * looked up in Google's revocation list ([RevocationList]). A Google-rooted, cryptographically
 * linked, unrevoked chain is a genuine live keybox; a revoked or software-rooted one is not.
 */
object KeyboxInspector {

    private val NAME_RE = Regex("^[A-Za-z0-9._-]+\\.xml$")

    // A real keybox holds 2-3 <Key> blocks of 3-4 certificates. Past these, the file is not a
    // keybox, and inspecting it would build a response many times its size (out of memory) and
    // spend seconds verifying signatures on the connection thread.
    private const val MAX_KEYS = 16
    private const val MAX_CERTS = 16

    /**
     * Coerce to a safe *.xml basename inside the module dir, or null. Mirrors the WebUI's safeName.
     */
    private fun safeName(raw: String): String? {
        val name = raw.trim().substringAfterLast('/').substringAfterLast('\\')
        if (name.isEmpty() || name.contains("..") || !NAME_RE.matches(name)) return null
        return name
    }

    fun inspect(rawName: String, forceRefresh: Boolean = false): JSONObject {
        val name = safeName(rawName) ?: return fail("invalid keybox name")
        val file = File(Const.DATA_DIR, name)
        if (!file.isFile) return fail("no such keybox: $name")
        // Pull-to-refresh on the detail page re-fetches Google's revocation list before
        // re-checking.
        if (forceRefresh) RevocationList.forceRefresh()
        return try {
            inspectDocument(newSafeBuilder().parse(file), name)
        } catch (e: Exception) {
            SystemLogger.warning("KeyboxInspector: failed to parse $name", e)
            fail("could not parse keybox: ${e.message}")
        }
    }

    /**
     * Inspect keybox XML that is not on disk yet — the WebUI's import sheet sends the picked file's
     * text so it can show a validity verdict before the user commits it. Same response shape as
     * [inspect], with an empty name. Nothing is written. A file that does not parse is still a
     * successful CHECK (ok:true) carrying `parseError`, so the WebUI can tell "this keybox is
     * broken" apart from "the daemon could not be asked".
     */
    fun check(raw: String): JSONObject {
        val xml = raw.removePrefix("\uFEFF")
        if (xml.isBlank()) return checkFail("the file is empty")
        // Android's DocumentBuilderFactory ignores the disallow-doctype feature newSafeBuilder asks
        // for, so refuse a DTD here: a keybox never has one, and an entity-expansion bomb would
        // otherwise run the daemon out of memory.
        if (xml.contains("<!DOCTYPE", ignoreCase = true) || xml.contains("<!ENTITY", ignoreCase = true)) {
            return checkFail("a keybox must not contain a DOCTYPE or ENTITY declaration")
        }
        return try {
            inspectDocument(newSafeBuilder().parse(InputSource(StringReader(xml))), "")
        } catch (e: Exception) {
            checkFail("not valid keybox XML: ${e.message}")
        } catch (e: StackOverflowError) {
            // Absurdly deep nesting. The connection thread only catches Exception, and an Error
            // escaping it would take the whole daemon down, so contain it here.
            checkFail("the XML is nested too deeply")
        } catch (e: OutOfMemoryError) {
            checkFail("the file is too large to inspect")
        }
    }

    private fun checkFail(msg: String) = JSONObject().put("ok", true).put("parseError", msg)

    private fun inspectDocument(doc: org.w3c.dom.Document, name: String): JSONObject {
        val root = doc.documentElement
        val kb = firstChild(root, "Keybox")
        val scope = kb ?: root
        val keyNodes = scope.getElementsByTagName("Key")
        require(keyNodes.length <= MAX_KEYS) {
            "${keyNodes.length} <Key> blocks; a keybox has at most $MAX_KEYS"
        }
        // The TA (rust/teesim-km/src/attest.rs) signs with the FIRST <Key algorithm="rsa"> and the
        // FIRST <Key algorithm="ecdsa"> anywhere in the document (exact, lowercase) and ignores the
        // rest, so only those decide whether the keybox will run.
        val all = root.getElementsByTagName("Key")
        val elems = (0 until all.length).mapNotNull { all.item(it) as? Element }
        val used = listOfNotNull(
            elems.firstOrNull { it.getAttribute("algorithm") == "rsa" },
            elems.firstOrNull { it.getAttribute("algorithm") == "ecdsa" },
        )
        val keys = JSONArray()
        for (i in 0 until keyNodes.length) {
            val ke = keyNodes.item(i) as? Element ?: continue
            val k = inspectKey(ke)
            if (ke in used) {
                k.put("usedByTeeSim", true)
                loadError(ke)?.let { k.put("loadError", it) }
            }
            keys.put(k)
        }
        val out = JSONObject()
            .put("ok", true)
            .put("name", name)
            .put("deviceId", kb?.getAttribute("DeviceID") ?: "")
            .put("revocationListAvailable", RevocationList.available())
            .put("keys", keys)
        if (used.isEmpty()) out.put("loadError", "no <Key algorithm=\"rsa\"> or <Key algorithm=\"ecdsa\">")
        return out
    }

    /**
     * Why the TA could not load or sign with [ke], or null when it can. Mirrors
     * rust/teesim-km/src/attest.rs `parse_algo` (a direct <PrivateKey> child; every <Certificate>
     * below the key base64-decodes; at least two of them) and the BoringSSL signer, which takes the
     * decoded DER as-is: PKCS#1 RSAPrivateKey for rsa, an RFC 5915 ECPrivateKey on P-256 for ecdsa
     * (curve field optional, but when present it must name P-256; see
     * rust/patches/kmr-crypto-boring-ec-group.patch). A PKCS#8 "BEGIN PRIVATE KEY" therefore loads
     * and then fails on the first attestation — this catches it up front. Finally the key must be
     * the leaf certificate's, or every chain it signs is broken.
     */
    private fun loadError(ke: Element): String? {
        val algo = ke.getAttribute("algorithm")
        val privEl = directChild(ke, "PrivateKey") ?: return "missing <PrivateKey>"
        if (privEl.textContent.isBlank()) return "empty <PrivateKey>"
        val der = decodeLikeLoader(privEl.textContent) ?: return "the private key is not valid base64"
        val certNodes = ke.getElementsByTagName("Certificate")
        for (i in 0 until certNodes.length) {
            val text = certNodes.item(i).textContent
            if (text.isBlank()) return "certificate ${i + 1} is empty"
            if (decodeLikeLoader(text) == null) return "certificate ${i + 1} is not valid base64"
        }
        if (certNodes.length < 2) return "needs at least 2 certificates, found ${certNodes.length}"
        val key =
            if (algo == "rsa") {
                rsaPkcs1(der) ?: return "the RSA private key must be PKCS#1 (BEGIN RSA PRIVATE KEY)"
            } else {
                ecSec1P256(der)
                    ?: return "the EC private key must be a SEC1 P-256 key (BEGIN EC PRIVATE KEY)"
            }
        val leaf = parsePem(certNodes.item(0).textContent)
            ?: return "the leaf certificate does not parse"
        if (!signsFor(key, leaf)) return "the private key does not match the leaf certificate"
        return null
    }

    /** attest.rs `decode_pem`: drop blank and "-----" lines and all whitespace, then base64. */
    private fun decodeLikeLoader(pem: String): ByteArray? {
        val b64 = StringBuilder()
        for (line in pem.lines()) {
            val t = line.trim()
            if (t.isEmpty() || t.startsWith("-----")) continue
            t.filterNotTo(b64) { it.isWhitespace() }
        }
        return try {
            Base64.getDecoder().decode(b64.toString())
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    /** A PKCS#1 RSAPrivateKey (what BoringSSL's RSA_parse_private_key reads), else null. */
    private fun rsaPkcs1(der: ByteArray): PrivateKey? =
        try {
            val k = org.bouncycastle.asn1.pkcs.RSAPrivateKey.getInstance(ASN1Sequence.getInstance(der))
            KeyFactory.getInstance("RSA").generatePrivate(
                RSAPrivateCrtKeySpec(
                    k.modulus, k.publicExponent, k.privateExponent, k.prime1, k.prime2,
                    k.exponent1, k.exponent2, k.coefficient,
                )
            )
        } catch (_: Exception) {
            null
        }

    /**
     * An RFC 5915 ECPrivateKey on P-256 (what EC_KEY_parse_private_key reads with the P-256 group),
     * else null: version 1, any curve field naming P-256, a scalar in [1, n-1], and any embedded
     * public point equal to d*G.
     */
    private fun ecSec1P256(der: ByteArray): PrivateKey? =
        try {
            val seq = ASN1Sequence.getInstance(der)
            val version = (seq.getObjectAt(0) as ASN1Integer).value
            val k = org.bouncycastle.asn1.sec.ECPrivateKey.getInstance(seq)
            val curve = ECNamedCurveTable.getByName("secp256r1")
            val d = k.key
            val params = k.parametersObject
            val pub = k.publicKey
            when {
                version != java.math.BigInteger.ONE -> null
                params != null && params != SECObjectIdentifiers.secp256r1 -> null
                d.signum() <= 0 || d >= curve.n -> null
                pub != null && curve.curve.decodePoint(pub.bytes) != curve.g.multiply(d).normalize() -> null
                else -> {
                    val spec = AlgorithmParameters.getInstance("EC")
                        .apply { init(ECGenParameterSpec("secp256r1")) }
                        .getParameterSpec(ECParameterSpec::class.java)
                    KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(d, spec))
                }
            }
        } catch (_: Exception) {
            null
        }

    /** Sign a probe with [key] and verify it with the leaf's public key. */
    private fun signsFor(key: PrivateKey, leaf: X509Certificate): Boolean =
        try {
            val alg = if (key.algorithm == "RSA") "SHA256withRSA" else "SHA256withECDSA"
            val probe = "teesim-keybox-check".toByteArray()
            val sig = Signature.getInstance(alg).run {
                initSign(key)
                update(probe)
                sign()
            }
            Signature.getInstance(alg).run {
                initVerify(leaf.publicKey)
                update(probe)
                verify(sig)
            }
        } catch (_: Exception) {
            false
        }

    private fun directChild(parent: Element, tag: String): Element? {
        var n = parent.firstChild
        while (n != null) {
            if (n is Element && n.tagName == tag) return n
            n = n.nextSibling
        }
        return null
    }

    /**
     * Canonical subject-DN -> keybox filename, across every `*.xml` keybox in the module dir. Used
     * to attribute a stored attestation key to the keybox that signed it: the key's leaf
     * certificate is issued by the keybox's signing (batch) cert, whose subject appears here, and
     * the batch/intermediate/ root certs of the key's chain are keybox subjects too — so a hit on
     * either the leaf's issuer or any chain subject names the signer. Best effort: an unparseable
     * keybox simply contributes nothing.
     */
    fun signerIndex(): Map<String, String> {
        val out = HashMap<String, String>()
        val files =
            File(Const.DATA_DIR).listFiles { f -> f.isFile && NAME_RE.matches(f.name) }
                ?: return out
        for (file in files) {
            try {
                val certNodes =
                    newSafeBuilder().parse(file).documentElement.getElementsByTagName("Certificate")
                for (i in 0 until certNodes.length) {
                    val cert = parsePem(certNodes.item(i).textContent) ?: continue
                    out[canonicalDn(cert.subjectX500Principal)] = file.name
                }
            } catch (e: Exception) {
                SystemLogger.warning("KeyboxInspector.signerIndex: skipping ${file.name}", e)
            }
        }
        return out
    }

    /**
     * Every keybox's signing chain as a set of its certificates' canonical subject DNs — one entry
     * per `<Key>` block (a keybox usually holds an ecdsa and an rsa chain), paired with the keybox
     * filename. Used to attribute a stored attestation key to a keybox only when the key's own
     * chain embeds that keybox's WHOLE chain, from the root certificate down through the
     * intermediate to the batch signer. A single shared root/intermediate — as a genuine device key
     * shares with a Google keybox — is not enough, so a coincidental match no longer names a
     * keybox. Best effort: an unparseable keybox or chain simply contributes nothing.
     */
    fun signerChains(): List<Pair<String, Set<String>>> {
        val out = ArrayList<Pair<String, Set<String>>>()
        val files =
            File(Const.DATA_DIR).listFiles { f -> f.isFile && NAME_RE.matches(f.name) }
                ?: return out
        for (file in files) {
            try {
                val root = newSafeBuilder().parse(file).documentElement
                val scope = firstChild(root, "Keybox") ?: root
                val keyNodes = scope.getElementsByTagName("Key")
                for (i in 0 until keyNodes.length) {
                    val ke = keyNodes.item(i) as? Element ?: continue
                    val certParent = firstChild(ke, "CertificateChain") ?: ke
                    val certNodes = certParent.getElementsByTagName("Certificate")
                    val dns = HashSet<String>()
                    for (j in 0 until certNodes.length) {
                        val cert = parsePem(certNodes.item(j).textContent) ?: continue
                        dns.add(canonicalDn(cert.subjectX500Principal))
                    }
                    if (dns.isNotEmpty()) out.add(file.name to dns)
                }
            } catch (e: Exception) {
                SystemLogger.warning("KeyboxInspector.signerChains: skipping ${file.name}", e)
            }
        }
        return out
    }

    /**
     * RFC 2253 canonical form of a DN, so subject/issuer strings compare regardless of encoding
     * quirks.
     */
    fun canonicalDn(p: javax.security.auth.x500.X500Principal): String =
        p.getName(javax.security.auth.x500.X500Principal.CANONICAL)

    private fun inspectKey(ke: Element): JSONObject {
        val out = JSONObject().put("algorithm", ke.getAttribute("algorithm").ifBlank { "?" })

        val priv = firstChild(ke, "PrivateKey")
        out.put("privateKeyPresent", priv != null && priv.textContent.contains("PRIVATE KEY"))

        val certParent = firstChild(ke, "CertificateChain") ?: ke
        val certNodes = certParent.getElementsByTagName("Certificate")
        require(certNodes.length <= MAX_CERTS) {
            "${certNodes.length} certificates in one chain; a keybox has at most $MAX_CERTS"
        }

        // Parse every slot; a null keeps its position so the signature pairing (cert[i] signed by
        // cert[i+1], the top cert self-signed) stays aligned even when one cert fails to decode.
        val parsed = ArrayList<X509Certificate?>()
        for (i in 0 until certNodes.length) parsed.add(parsePem(certNodes.item(i).textContent))
        val valid = parsed.filterNotNull()

        val revChecked = RevocationList.available()
        val certs = JSONArray()
        var anyRevoked = false
        var chainVerified = valid.isNotEmpty() && valid.size == parsed.size
        for (i in parsed.indices) {
            val cert = parsed[i]
            if (cert == null) {
                certs.put(JSONObject().put("index", i).put("error", "could not parse certificate"))
                chainVerified = false
                continue
            }
            val j = certJson(i, cert)

            // Cryptographic linkage: every cert is signed by the next one up; a self-signed root
            // signs itself. When the top cert is not self-signed the real root is not embedded (the
            // chain ends at an intermediate) — there is nothing in-chain to check it against, so
            // leave it and let RootPublicKey.authorityOf decide its trust.
            val isTop = i == parsed.size - 1
            val selfSigned = cert.subjectX500Principal == cert.issuerX500Principal
            val parentKey =
                when {
                    isTop && !selfSigned -> null
                    isTop -> cert.publicKey
                    else -> parsed[i + 1]?.publicKey
                }
            val sigValid = parentKey?.let {
                try {
                    cert.verify(it)
                    true
                } catch (_: Exception) {
                    false
                }
            }
            if (sigValid != null) j.put("signatureValid", sigValid)
            if (sigValid == false) chainVerified = false

            j.put("revocationChecked", revChecked)
            if (revChecked) {
                val rev = RevocationList.status(cert.serialNumber)
                if (rev != null) {
                    anyRevoked = true
                    j.put("revoked", true)
                        .put("revocationStatus", rev.optString("status", "REVOKED"))
                        .put("revocationReason", rev.optString("reason", ""))
                } else {
                    j.put("revoked", false)
                }
            }
            certs.put(j)
        }

        val authority = RootPublicKey.authorityOf(valid)
        // Tag the top-most parsed cert with the verdict, so the root row can show it.
        val topIndex = parsed.indexOfLast { it != null }
        if (topIndex >= 0) certs.optJSONObject(topIndex)?.put("rootAuthority", authority)

        out.put("chainLength", certNodes.length)
        out.put("certs", certs)
        out.put("linkage", linkage(valid))
        out.put("rootAuthority", authority)
        out.put("googleSigned", authority == RootPublicKey.GOOGLE)
        out.put("chainVerified", chainVerified)
        out.put("revoked", anyRevoked)
        out.put("revocationChecked", revChecked)
        return out
    }

    private fun certJson(index: Int, cert: X509Certificate): JSONObject {
        val now = System.currentTimeMillis()
        val (keyAlgo, keySize) = keyInfo(cert)
        return JSONObject()
            .put("index", index)
            .put("subject", cert.subjectX500Principal.name)
            .put("issuer", cert.issuerX500Principal.name)
            .put("serial", cert.serialNumber.toString(16))
            .put("notBefore", cert.notBefore.time)
            .put("notAfter", cert.notAfter.time)
            .put("expired", cert.notAfter.time < now)
            .put("notYetValid", cert.notBefore.time > now)
            .put("sigAlg", cert.sigAlgName)
            .put("keyAlgorithm", keyAlgo)
            .put("keySize", keySize)
            .put("isCa", cert.basicConstraints >= 0)
            .put("selfSigned", cert.subjectX500Principal == cert.issuerX500Principal)
    }

    private fun keyInfo(cert: X509Certificate): Pair<String, Int> =
        when (val pk = cert.publicKey) {
            is RSAPublicKey -> "RSA" to pk.modulus.bitLength()
            is ECPublicKey -> "EC" to pk.params.curve.field.fieldSize
            else -> (pk.algorithm ?: "?") to 0
        }

    /** "ok" when each cert's issuer is the next cert's subject; "broken" otherwise. */
    private fun linkage(chain: List<X509Certificate>): String {
        if (chain.isEmpty()) return "empty"
        if (chain.size == 1) return "single"
        for (i in 0 until chain.size - 1) {
            if (chain[i].issuerX500Principal != chain[i + 1].subjectX500Principal) return "broken"
        }
        return "ok"
    }

    private fun parsePem(text: String): X509Certificate? =
        try {
            val body =
                text
                    .replace("-----BEGIN CERTIFICATE-----", "")
                    .replace("-----END CERTIFICATE-----", "")
                    .replace(Regex("\\s"), "")
            if (body.isEmpty()) null
            else
                CertificateFactory.getInstance("X.509")
                    .generateCertificate(ByteArrayInputStream(Base64.getDecoder().decode(body)))
                    as X509Certificate
        } catch (e: Exception) {
            null
        }

    /** A DocumentBuilder with DTD/external-entity processing off — it parses an untrusted file. */
    private fun newSafeBuilder() =
        DocumentBuilderFactory.newInstance()
            .apply {
                isNamespaceAware = false
                for (f in
                    listOf(
                        "http://apache.org/xml/features/disallow-doctype-decl" to true,
                        "http://xml.org/sax/features/external-general-entities" to false,
                        "http://xml.org/sax/features/external-parameter-entities" to false,
                    )) {
                    try {
                        setFeature(f.first, f.second)
                    } catch (_: Exception) {}
                }
                isExpandEntityReferences = false
            }
            .newDocumentBuilder()

    private fun firstChild(parent: Element, tag: String): Element? {
        val n = parent.getElementsByTagName(tag)
        return if (n.length > 0) n.item(0) as? Element else null
    }

    private fun fail(msg: String) = JSONObject().put("ok", false).put("error", msg)
}
