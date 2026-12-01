/** A return address on the issuer's own origin, or "" for anything else. */
export function sameOriginNext(value: string | null, issuer: string): string {
  if (!value) return "";
  try {
    const origin = new URL(issuer).origin;
    const url = new URL(value, origin);
    // blob: URLs can carry the same origin but are not a page to return to.
    const web = url.protocol === "https:" || url.protocol === "http:";
    return web && url.origin === origin ? url.href : "";
  } catch {
    return "";
  }
}
