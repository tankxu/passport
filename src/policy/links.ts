import { clientById, PolicyError, type PassportClient } from "./clients.ts";

export interface AppLink {
  user_id: string;
  app: string;
  external_id: string;
}

interface StoredLink extends AppLink {
  id: string;
  created_at: number;
}

interface LinkRequest {
  sub: string;
  app: string;
  externalId: string;
}

interface PassportUser {
  id: string;
  email: string;
  emailVerified: boolean;
  name: string | null;
}

export function hasLink(links: readonly Pick<AppLink, "app">[], app: string): boolean {
  return links.some((link) => link.app === app);
}

export function authorizeGate(
  clientId: string,
  links: readonly Pick<AppLink, "app">[],
  clients: readonly PassportClient[],
): void {
  const required = clientById(clients, clientId)?.requires;
  if (!required || hasLink(links, required)) return;
  throw new PolicyError(
    `${clientId}_requires_${required}`,
    `${clientId} requires a ${required} registration`,
  );
}

export function snapshot(user: PassportUser, links: readonly AppLink[], clients: readonly PassportClient[]) {
  const userLinks = links.filter((link) => link.user_id === user.id);
  const allowed: Record<string, boolean> = {};
  for (const client of clients) {
    if (client.requires) allowed[`${client.id}_allowed`] = hasLink(userLinks, client.requires);
  }
  return {
    sub: user.id,
    email: user.email,
    email_verified: user.emailVerified,
    display_name: user.name,
    apps: userLinks.map((link) => link.app).sort(),
    ...allowed,
  };
}

function normalizeLink(request: LinkRequest, clients: readonly PassportClient[]): AppLink {
  if (!clientById(clients, request.app)) throw new PolicyError("not_found", "unknown app");
  const external_id = request.externalId.trim();
  if (!external_id) throw new PolicyError("not_found", "external_id required");
  return { user_id: request.sub, app: request.app, external_id };
}

function findExistingLink<T extends AppLink>(
  links: readonly T[],
  requested: AppLink,
  clients: readonly PassportClient[],
): T | undefined {
  const userLinks = links.filter((link) => link.user_id === requested.user_id);
  authorizeGate(requested.app, userLinks, clients);

  const taken = links.find((link) => link.app === requested.app && link.external_id === requested.external_id);
  if (taken && taken.user_id !== requested.user_id) {
    throw new PolicyError("conflict", "external id already linked to another sub");
  }

  const existing = userLinks.find((link) => link.app === requested.app);
  if (existing && existing.external_id !== requested.external_id) {
    throw new PolicyError("conflict", "this sub is already linked to another id in that app");
  }
  return existing;
}

export function linkApp(links: readonly AppLink[], request: LinkRequest, clients: readonly PassportClient[]): AppLink {
  const requested = normalizeLink(request, clients);
  return findExistingLink(links, requested, clients) ?? requested;
}

interface D1Statement<Statement> {
  bind(...values: (string | number)[]): Statement;
}

interface D1Database<Statement> {
  prepare(query: string): Statement;
  batch<T>(statements: Statement[]): Promise<{ results: T[] }[]>;
}

export async function ensureLink<Statement extends D1Statement<Statement>>(
  db: D1Database<Statement>,
  request: LinkRequest,
  clients: readonly PassportClient[],
): Promise<StoredLink> {
  const requested = normalizeLink(request, clients);
  const { user_id, app, external_id } = requested;
  const required = clientById(clients, app)?.requires ?? "";
  const insert = db.prepare(`
    INSERT INTO app_link (id, user_id, app, external_id, created_at)
    SELECT ?1, ?2, ?3, ?4, ?5
    WHERE ?6 = '' OR EXISTS (
      SELECT 1 FROM app_link WHERE user_id = ?2 AND app = ?6
    )
    ON CONFLICT DO NOTHING
  `).bind(crypto.randomUUID(), user_id, app, external_id, Date.now(), required);
  const read = db.prepare(`
    SELECT id, user_id, app, external_id, created_at FROM app_link
    WHERE (user_id = ?1 AND (app = ?2 OR app = ?3)) OR (app = ?2 AND external_id = ?4)
  `).bind(user_id, app, required || app, external_id);

  const [, readResult] = await db.batch<StoredLink>([insert, read]);
  if (!readResult) throw new Error("app_link query returned no result");
  const existing = findExistingLink(readResult.results, requested, clients);
  if (!existing) throw new Error("app_link insert did not produce a row");
  return existing;
}
