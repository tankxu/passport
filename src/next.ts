/** A return address on the issuer's own origin, or "" for anything else. */
export function sameOriginNext(value: string | null, issuer: string): string {
  if (!value) return "";
  try {
    const origin = new URL(issuer).origin;
    const url = new URL(value, origin);
    return url.origin === origin ? url.href : "";
  } catch {
    return "";
  }
}
