import { createHash, timingSafeEqual } from "node:crypto";

export class PolicyError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.code = code;
  }
}

export interface ClientProvision {
  url: string;
  /** Client id that receives the external id returned by `url`. */
  linkAs: string;
  /** When set, the whole `external_id` in the response must match. Otherwise any short token is accepted. */
  externalIdPattern?: string;
}

/** One legacy `/v1/connect` client. Its secret is a key in `CLIENT_SECRETS`, not a field here. */
export interface PassportClient {
  id: string;
  redirects: readonly string[];
  /** Authorize and link only when this user already has a link to `requires`. */
  requires?: string;
  provision?: ClientProvision;
}

/** Parsed `CLIENT_SECRETS`. `ok: false` means the whole binding is unusable. */
export type ClientSecretMap =
  | { ok: true; secrets: Record<string, string> }
  | { ok: false };

const CLIENT_ID = /^[a-z][a-z0-9_-]{0,63}$/;

// SHA-256 fingerprints of the two published development defaults.
const publishedDefaults = new Set([
  "7848561242909e871b3c27b1822d5cd2f71b0415252866ea1b2d1c08aa65a602",
  "b767014ae8a00d48a50591b60d30e9e7578c76aaa9a37461fc0049a623a052c6",
]);

/** https, or http on loopback for local development. */
export function isHttpUrl(value: string): boolean {
  try {
    const url = new URL(value);
    if (url.protocol === "https:") return true;
    return url.protocol === "http:" && (url.hostname === "127.0.0.1" || url.hostname === "localhost");
  } catch {
    return false;
  }
}

export function parsePassportClients(raw: string | undefined): PassportClient[] {
  const text = raw?.trim();
  if (!text) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("PASSPORT_CLIENTS is not valid JSON");
  }
  if (!Array.isArray(parsed)) throw new Error("PASSPORT_CLIENTS must be a JSON array");

  const clients = parsed.map((item, index) => {
    const where = `PASSPORT_CLIENTS[${index}]`;
    if (!item || typeof item !== "object" || Array.isArray(item)) throw new Error(`${where} must be an object`);
    const row = item as Record<string, unknown>;
    if (typeof row.id !== "string" || !CLIENT_ID.test(row.id)) throw new Error(`${where}.id must be a lowercase client id`);
    if (!Array.isArray(row.redirects) || row.redirects.length === 0 ||
        !row.redirects.every((uri) => typeof uri === "string" && isHttpUrl(uri))) {
      throw new Error(`${where}.redirects must be absolute https URLs`);
    }
    if (row.requires !== undefined && (typeof row.requires !== "string" || !CLIENT_ID.test(row.requires))) {
      throw new Error(`${where}.requires must be a client id`);
    }
    let provision: ClientProvision | undefined;
    if (row.provision !== undefined) {
      if (!row.provision || typeof row.provision !== "object" || Array.isArray(row.provision)) {
        throw new Error(`${where}.provision must be an object`);
      }
      const hook = row.provision as Record<string, unknown>;
      if (typeof hook.url !== "string" || !isHttpUrl(hook.url)) throw new Error(`${where}.provision.url must be an https URL`);
      if (typeof hook.linkAs !== "string" || !CLIENT_ID.test(hook.linkAs)) {
        throw new Error(`${where}.provision.linkAs must be a client id`);
      }
      if (hook.externalIdPattern !== undefined && (typeof hook.externalIdPattern !== "string" || !hook.externalIdPattern)) {
        throw new Error(`${where}.provision.externalIdPattern must be a regular expression`);
      }
      if (typeof hook.externalIdPattern === "string") {
        try {
          wholeMatch(hook.externalIdPattern);
        } catch {
          throw new Error(`${where}.provision.externalIdPattern is not a regular expression`);
        }
      }
      provision = {
        url: hook.url,
        linkAs: hook.linkAs,
        ...(typeof hook.externalIdPattern === "string" ? { externalIdPattern: hook.externalIdPattern } : {}),
      };
    }
    return {
      id: row.id,
      redirects: row.redirects as string[],
      ...(typeof row.requires === "string" ? { requires: row.requires } : {}),
      ...(provision ? { provision } : {}),
    };
  });

  const ids = new Set(clients.map((client) => client.id));
  if (ids.size !== clients.length) throw new Error("PASSPORT_CLIENTS has a duplicate id");
  for (const client of clients) {
    if (client.requires === client.id) throw new Error(`${client.id} cannot require itself`);
    if (client.requires && !ids.has(client.requires)) throw new Error(`${client.id} requires an unknown client`);
    if (client.provision && !client.requires) throw new Error(`${client.id} has provision but no requires`);
    if (client.provision && client.provision.linkAs !== client.requires) {
      throw new Error(`${client.id} provision.linkAs must equal requires`);
    }
  }
  return clients;
}

/** The pattern must match the whole value, so `member:\\d+` does not accept `xmember:1junk`. */
export function wholeMatch(pattern: string): RegExp {
  // Compile it alone first: an unbalanced pattern such as `a)|(.*` would otherwise escape the anchors.
  new RegExp(pattern);
  return new RegExp(`^(?:${pattern})$`);
}

export function clientById(clients: readonly PassportClient[], clientId: string): PassportClient | undefined {
  return clients.find((client) => client.id === clientId);
}

export function checkRedirect(clients: readonly PassportClient[], clientId: string, redirectUri: string): void {
  const client = clientById(clients, clientId);
  if (!client) throw new PolicyError("forbidden", "unknown client");
  if (!client.redirects.includes(redirectUri)) throw new PolicyError("forbidden", "redirect_uri is not registered");
}

export function client_secret_ok(
  presented: string | null | undefined,
  expected: string | null | undefined,
): boolean {
  const supplied = presented?.trim();
  const configured = expected?.trim();
  if (!supplied || !configured || configured.startsWith("change-me")) return false;

  const expectedDigest = createHash("sha256").update(configured).digest();
  if (publishedDefaults.has(expectedDigest.toString("hex"))) return false;

  const presentedDigest = createHash("sha256").update(supplied).digest();
  return timingSafeEqual(presentedDigest, expectedDigest);
}

/** One JSON object of client id to client_secret. Extra keys are ignored. A bad binding rejects every client. */
export function parseClientSecrets(raw: string | undefined): ClientSecretMap {
  const text = raw?.trim();
  if (!text) return { ok: false };
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return { ok: false };
  const secrets: Record<string, string> = Object.create(null);
  for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
    if (!CLIENT_ID.test(key) || typeof value !== "string") continue;
    secrets[key] = value;
  }
  return { ok: true, secrets };
}

export function clientSecretOk(
  clientId: string,
  presented: string | null | undefined,
  parsed: ClientSecretMap,
): boolean {
  if (!parsed.ok || !Object.hasOwn(parsed.secrets, clientId)) return false;
  return client_secret_ok(presented, parsed.secrets[clientId]);
}

export function policyStatus(code: string): number {
  if (code === "not_found") return 404;
  if (code === "conflict") return 409;
  return 403;
}
