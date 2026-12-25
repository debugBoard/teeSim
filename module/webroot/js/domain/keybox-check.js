// The import sheet's keybox validity verdict, derived from a keyboxInspect/keyboxCheck response.
// Pure and DOM-free (exercised by tests/domain.test.mjs).
//
// issues   — the keybox will not work: teeSim cannot load or sign with it (the daemon's loadError,
//            which mirrors the TA's own loader), or attestations it signs would be rejected
//            (revoked, broken or untrusted chain, expired certificate).
// warnings — nothing is known to be wrong, but something could not be confirmed: Google's
//            revocation list was unavailable, so "not revoked" is unproven.
// Valid means no issues AND no warnings.

const ROOT_ISSUE = {
  aosp: "roots in the AOSP software test key, not a hardware-backed keybox",
  unknown: "does not root in a recognized attestation authority",
  none: "has no root certificate",
};

// -> { issues: [str], warnings: [str] }
export function keyboxIssues(data) {
  if (!data) return { issues: ["Could not check this keybox."], warnings: [] };
  if (data.parseError) return { issues: [capitalize(data.parseError) + "."], warnings: [] };
  const keys = Array.isArray(data.keys) ? data.keys : [];
  if (!keys.length) return { issues: ["No <Key> blocks found — this is not a usable keybox."], warnings: [] };

  const issues = [];
  if (data.loadError) issues.push("teeSim cannot load it: " + data.loadError + ".");
  // Only the keys the TA signs with matter (the first rsa and first ecdsa <Key>); any further
  // <Key> blocks are never read, so a broken one cannot stop the keybox working.
  const used = keys.filter((k) => k.usedByTeeSim);
  for (const k of used.length ? used : keys) {
    const tag = (k.algorithm || "?").toUpperCase() + " key: ";
    if (k.loadError) issues.push(tag + "teeSim cannot sign with it — " + k.loadError + ".");
    else if (!k.privateKeyPresent) issues.push(tag + "no private key.");
    if (!k.chainLength) issues.push(tag + "no certificates.");
    if (k.revoked) issues.push(tag + "a certificate is revoked by Google.");
    if (k.chainVerified === false) issues.push(tag + "the certificate chain does not verify.");
    const trusted = k.rootAuthority === "google" || k.rootAuthority === "knox";
    if (k.chainLength && !trusted) issues.push(tag + (ROOT_ISSUE[k.rootAuthority] || ROOT_ISSUE.unknown) + ".");
    const certs = Array.isArray(k.certs) ? k.certs : [];
    if (certs.some((c) => c.expired)) issues.push(tag + "a certificate has expired.");
    if (certs.some((c) => c.notYetValid)) issues.push(tag + "a certificate is not valid yet.");
  }

  const warnings = [];
  const unchecked = data.revocationListAvailable === false || keys.some((k) => k.revocationChecked === false);
  if (unchecked && !keys.some((k) => k.revoked)) {
    warnings.push("Google's revocation list could not be downloaded, so it is not confirmed that this keybox is unrevoked.");
  }
  return { issues, warnings };
}

function capitalize(s) {
  const t = String(s);
  return t.charAt(0).toUpperCase() + t.slice(1);
}
