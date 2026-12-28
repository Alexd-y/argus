export const VERIFICATION_TXT_PREFIX = "ragnarok-verify=";
export const VERIFICATION_RELATIVE_HOST = "_ragnarok-verify";
export const VERIFICATION_FILE_PATH = "/.well-known/ragnarok-verify.txt";

export function normalizeHostname(host: string): string {
  const hostname = host.replace(/^https?:\/\//, "").split("/")[0].split(":")[0].toLowerCase();
  return hostname.replace(/^www\./, "");
}

export function isIpAddress(host: string): boolean {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(normalizeHostname(host));
}

export function verificationRecordHost(target: string): string {
  return `${VERIFICATION_RELATIVE_HOST}.${normalizeHostname(target)}`;
}

export function verificationFileUrl(target: string): string {
  return `https://${normalizeHostname(target)}${VERIFICATION_FILE_PATH}`;
}

/** DNS name queried for the ownership TXT record. */
export function verificationDnsNames(target: string): string[] {
  const host = normalizeHostname(target);
  if (!host || isIpAddress(host)) return [];
  return [`${VERIFICATION_RELATIVE_HOST}.${host}`];
}

export function dnsNameBelongsToTarget(dnsName: string, target: string): boolean {
  const host = normalizeHostname(target);
  const name = dnsName.replace(/\.$/, "").toLowerCase();
  if (!host || !name || isIpAddress(host)) return false;
  return name === host || name.endsWith(`.${host}`);
}

export function isVerificationToken(token: string): boolean {
  return token.startsWith(VERIFICATION_TXT_PREFIX) && token.length > VERIFICATION_TXT_PREFIX.length;
}

/**
 * Test-stand escape hatch: when set, domain-ownership verification is bypassed so
 * any target can be scanned through the UI without a DNS TXT / well-known file.
 *
 * DANGER: this removes the control that stops a user from scanning domains they
 * don't own. Enable ONLY on an isolated test deployment, never in production.
 * Read server-side (the enforcement is server-side); the NEXT_PUBLIC_ alias is
 * accepted for parity with the legacy admin Frontend.
 */
export function isDomainVerificationDisabled(): boolean {
  const v = (
    process.env.DISABLE_DOMAIN_VERIFICATION ||
    process.env.NEXT_PUBLIC_DISABLE_DOMAIN_VERIFICATION ||
    ""
  )
    .trim()
    .toLowerCase();
  return v === "1" || v === "true" || v === "yes" || v === "on";
}
