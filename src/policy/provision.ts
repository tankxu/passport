import { wholeMatch } from "./clients.ts";

export async function provisionLinkedMember(
  fetchImpl: typeof fetch,
  opts: {
    serviceKey: string;
    email: string;
    name: string | null;
    sub: string;
    url: string;
    externalIdPattern?: string;
  },
): Promise<{ externalId: string } | null> {
  if (!opts.serviceKey.trim() || !opts.email || !opts.sub || !opts.url) return null;
  let response: Response;
  try {
    response = await fetchImpl(opts.url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Service-Key": opts.serviceKey,
      },
      body: JSON.stringify({
        email: opts.email,
        display_name: opts.name,
        sub: opts.sub,
      }),
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    return null;
  }
  if (!response.ok) return null;
  const body: unknown = await response.json().catch(() => null);
  if (!body || typeof body !== "object" || !("external_id" in body)) return null;
  const externalId = (body as { external_id?: unknown }).external_id;
  if (typeof externalId !== "string" || !externalId.trim() || externalId.length > 200) return null;
  if (opts.externalIdPattern && !wholeMatch(opts.externalIdPattern).test(externalId)) return null;
  return { externalId };
}
