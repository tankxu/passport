import {
  oauthProviderAuthServerMetadata,
  oauthProviderOpenIdConfigMetadata,
  verifyOAuthQueryParams,
} from "@better-auth/oauth-provider";
import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { AUTH_PATH, authHandlerPath, authRouteBase, createAuth, normalizeEmail, SEND_OTP, SIGN_IN_OTP, type Env } from "./auth.ts";
import { passportLanguage, preferredLanguage } from "./locale.ts";
import { sameOriginNext } from "./next.ts";
import { accountPage, afterLoginTarget, consentPage, quizPage, signInPage } from "./pages.ts";
import { quizMode } from "./quiz/plugin.ts";
import { checkRedirect, clientById, clientSecretOk, parseClientSecrets, parsePassportClients, PolicyError, policyStatus } from "./policy/clients.ts";
import { authorizeGate, ensureLink, hasLink, snapshot, type AppLink } from "./policy/links.ts";
import { provisionLinkedMember } from "./policy/provision.ts";

type Auth = ReturnType<typeof createAuth>;
type PassportUser = Parameters<typeof snapshot>[0];

const error = (status: number, code: string) =>
  Response.json({ error: { code }, code }, { status, headers: { "Cache-Control": "no-store" } });

function stripPassport(request: Request): Request {
  const url = new URL(request.url);
  if (url.pathname === "/passport" || url.pathname.startsWith("/passport/")) {
    url.pathname = url.pathname.slice("/passport".length) || "/";
    return new Request(url, request);
  }
  return request;
}

function sha256(value: string) {
  return createHash("sha256").update(value).digest();
}

function serviceKeyOk(presented: string | null, expected?: string): boolean {
  return Boolean(presented?.trim() && expected?.trim() && timingSafeEqual(sha256(presented), sha256(expected)));
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

async function jsonObject(request: Request) {
  const contentType = request.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") return null;
  const value: unknown = await request.json().catch(() => null);
  return isObject(value) ? value : null;
}

function otpRequest(auth: Auth, request: Request, issuer: string, endpoint: string, body: object) {
  const url = new URL(request.url);
  url.pathname = authRouteBase(issuer).basePath + endpoint;
  url.search = "";
  const headers = new Headers({ "Content-Type": "application/json", Accept: "application/json" });
  for (const name of ["accept-language", "cf-connecting-ip", "origin", "referer", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"]) {
    const value = request.headers.get(name);
    if (value) headers.set(name, value);
  }
  return auth.handler(new Request(url, { method: "POST", headers, body: JSON.stringify(body) }));
}

async function passcode(auth: Auth, request: Request, issuer: string, body: Record<string, unknown>, send: boolean) {
  const email = normalizeEmail(body.email);
  if (!email) return error(400, "invalid_email");

  if (send) {
    const response = await otpRequest(auth, request, issuer, SEND_OTP, { email, type: "sign-in" });
    if (response.status === 429) return error(429, "cooldown");
    if (response.ok) return new Response(null, { status: 202, headers: { "Cache-Control": "no-store" } });
    return error(response.status, response.status === 400 ? "invalid_email" : "request_failed");
  }

  const code = typeof body.code === "string" ? body.code.trim() : "";
  if (!/^\d{6}$/.test(code)) return error(401, "invalid_code");
  const response = await otpRequest(auth, request, issuer, SIGN_IN_OTP, { email, otp: code });
  if (response.status === 429) return error(429, "rate_limited");
  if (response.status >= 500) return error(500, "internal_error");
  if (!response.ok) return error(401, "invalid_code");

  const result: unknown = await response.json();
  if (!isObject(result) || !isObject(result.user) || typeof result.user.id !== "string" ||
      typeof result.user.email !== "string") {
    return error(500, "internal_error");
  }
  return Response.json(
    {
      sub: result.user.id,
      email: result.user.email,
      user: { sub: result.user.id, email: result.user.email },
    },
    { headers: { "Cache-Control": "no-store" } },
  );
}

async function appLinks(db: D1Database, sub: string) {
  const { results } = await db.prepare(
    "SELECT user_id, app, external_id FROM app_link WHERE user_id = ?",
  ).bind(sub).all<AppLink>();
  return results;
}

interface UserRow {
  id: string;
  email: string;
  emailVerified: number;
  name: string;
}

function passportUser(row: UserRow): PassportUser {
  return { id: row.id, email: row.email, emailVerified: Boolean(row.emailVerified), name: row.name || null };
}

async function linkIdentity(db: D1Database, env: Env, body: Record<string, unknown>) {
  const email = normalizeEmail(body.email);
  if (!email) return error(400, "invalid_email");
  const clients = parsePassportClients(env.PASSPORT_CLIENTS);
  const { app, external_id: externalId, display_name: name } = body;
  if (typeof app !== "string" || !clientById(clients, app)) return error(404, "not_found");
  if (typeof externalId !== "string" || !externalId.trim() ||
      (name !== undefined && name !== null && typeof name !== "string")) {
    return error(400, "invalid_request");
  }
  let user = await db.prepare("SELECT id, email, emailVerified, name FROM user WHERE email = ?")
    .bind(email).first<UserRow>();
  if (!user) {
    authorizeGate(app, [], clients);
    const now = new Date().toISOString();
    // An existing external ID may not provision a second user.
    await db.prepare(`
      INSERT INTO user (id, email, emailVerified, name, createdAt, updatedAt)
      SELECT ?1, ?2, 0, ?3, ?4, ?4
      WHERE NOT EXISTS (SELECT 1 FROM app_link WHERE app = ?5 AND external_id = ?6)
      ON CONFLICT(email) DO NOTHING
    `).bind(crypto.randomUUID(), email, name?.trim() ?? "", now, app, externalId.trim()).run();
    user = await db.prepare("SELECT id, email, emailVerified, name FROM user WHERE email = ?")
      .bind(email).first<UserRow>();
    if (!user) return error(409, "conflict");
  }

  await ensureLink(db, { sub: user.id, app, externalId }, clients);
  const displayName = name?.trim() || "";
  if (displayName && !user.name) {
    user = await db.prepare(`
      UPDATE user SET
        name = ?1, updatedAt = ?2
      WHERE id = ?3 AND name = '' RETURNING id, email, emailVerified, name
    `).bind(displayName, new Date().toISOString(), user.id).first<UserRow>() ?? user;
  }
  return Response.json(snapshot(passportUser(user), await appLinks(db, user.id), clients), {
    headers: { "Cache-Control": "no-store" },
  });
}

async function authorize(auth: Auth, env: Env, request: Request, body: Record<string, unknown>) {
  const { client_id: clientId, redirect_uri: redirectUri, state } = body;
  if (typeof clientId !== "string" || typeof redirectUri !== "string" ||
      typeof state !== "string" || !state || state.length > 500) {
    return error(400, "invalid_request");
  }
  const origin = request.headers.get("Origin");
  if (origin && origin !== new URL(env.BETTER_AUTH_URL).origin) return error(403, "forbidden");
  const session = await auth.api.getSession({ headers: request.headers });
  if (!session) return error(401, "unauthorized");
  const clients = parsePassportClients(env.PASSPORT_CLIENTS);
  checkRedirect(clients, clientId, redirectUri);

  const sub = session.user.id;
  let links = await appLinks(env.DB, sub);
  const client = clientById(clients, clientId);
  // A client may fill a missing required link by calling its own provision URL.
  if (client?.provision && client.requires && !hasLink(links, client.requires) && session.user.emailVerified) {
    const created = await provisionLinkedMember(fetch, {
      serviceKey: env.LINK_SERVICE_KEY ?? "",
      email: session.user.email,
      name: session.user.name || null,
      sub,
      url: client.provision.url,
      externalIdPattern: client.provision.externalIdPattern,
    }).catch(() => null);
    if (created) {
      await ensureLink(env.DB, { sub, app: client.provision.linkAs, externalId: created.externalId }, clients);
      links = await appLinks(env.DB, sub);
    }
  }
  authorizeGate(clientId, links, clients);
  const code = randomBytes(32).toString("hex");
  const now = Date.now();
  await env.DB.prepare(`
    INSERT INTO auth_code (id, user_id, client_id, redirect_uri, code_hash, expires_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).bind(crypto.randomUUID(), sub, clientId, redirectUri, sha256(code).toString("hex"), now + 300_000).run();

  const redirect = new URL(redirectUri);
  redirect.searchParams.set("code", code);
  redirect.searchParams.set("state", state);
  return Response.json(
    { code, redirect_to: redirect.href, sub },
    { headers: { "Cache-Control": "no-store" } },
  );
}

async function exchange(env: Env, body: Record<string, unknown>) {
  const { client_id: clientId, client_secret: secret, code, redirect_uri: redirectUri } = body;
  const clients = parsePassportClients(env.PASSPORT_CLIENTS);
  const secrets = parseClientSecrets(env.CLIENT_SECRETS);
  if (typeof clientId !== "string" || typeof secret !== "string" || !clientSecretOk(clientId, secret, secrets)) {
    return error(401, "invalid_client");
  }
  if (typeof code !== "string" || !code || typeof redirectUri !== "string") return error(400, "invalid_request");
  checkRedirect(clients, clientId, redirectUri);

  const hash = sha256(code).toString("hex");
  const row = await env.DB.prepare(`
    SELECT id, user_id, expires_at FROM auth_code
    WHERE code_hash = ? AND client_id = ? AND redirect_uri = ? AND consumed_at IS NULL
  `).bind(hash, clientId, redirectUri).first<{ id: string; user_id: string; expires_at: number }>();
  if (!row) return error(401, "invalid_code");
  if (row.expires_at <= Date.now()) return error(410, "code_expired");

  const user = await env.DB.prepare("SELECT id, email, emailVerified, name FROM user WHERE id = ?")
    .bind(row.user_id).first<UserRow>();
  if (!user) return error(401, "invalid_code");
  const links = await appLinks(env.DB, user.id);
  authorizeGate(clientId, links, clients);

  // The conditional update allows only one exchange, including concurrent requests.
  const now = Date.now();
  const required = clientById(clients, clientId)?.requires ?? "";
  const consumed = await env.DB.prepare(`
    UPDATE auth_code SET consumed_at = ?1
    WHERE id = ?2 AND consumed_at IS NULL AND expires_at > ?1
      AND (?3 = '' OR EXISTS (
        SELECT 1 FROM app_link WHERE user_id = ?4 AND app = ?3
      ))
    RETURNING id
  `).bind(now, row.id, required, user.id).first();
  if (!consumed) {
    if (row.expires_at <= now) return error(410, "code_expired");
    if (required) authorizeGate(clientId, await appLinks(env.DB, user.id), clients);
    return error(401, "invalid_code");
  }
  return Response.json(snapshot(passportUser(user), links, clients), { headers: { "Cache-Control": "no-store" } });
}

async function handle(request: Request, env: Env, ctx: ExecutionContext) {
  const incoming = new URL(request.url);
  if (request.method === "GET" || request.method === "HEAD") {
    if (incoming.pathname === "/passport" || incoming.pathname === "/passport/") {
      incoming.pathname = "/passport/login";
      return Response.redirect(incoming.toString(), 302);
    }
  }
  const handlerPath = authHandlerPath(incoming.pathname, env.BETTER_AUTH_URL);
  if (handlerPath) {
    const authUrl = new URL(request.url);
    if (authUrl.pathname !== handlerPath) {
      authUrl.pathname = handlerPath;
      request = new Request(authUrl, request);
    }
    return createAuth(env, ctx).handler(request);
  }
  request = stripPassport(request);
  const url = new URL(request.url);
  const path = url.pathname;
  if (request.method === "GET" && path === "/healthz") {
    return Response.json({ status: "ok", service: "passport", stack: "better-auth" });
  }

  if (request.method === "GET") {
    if (path === "/.well-known/oauth-authorization-server" ||
        path === "/.well-known/oauth-authorization-server/api/auth") {
      return oauthProviderAuthServerMetadata(createAuth(env, ctx))(request);
    }
    if (path === "/.well-known/openid-configuration" || path === AUTH_PATH + "/.well-known/openid-configuration") {
      return oauthProviderOpenIdConfigMetadata(createAuth(env, ctx))(request);
    }
    const pageRoute = /^\/(?:(en|zh|th)\/)?(sign-in|login|consent|quiz|account)\/?$/.exec(path);
    if (pageRoute) {
      const [, locale, route] = pageRoute;
      if (route === "quiz" && quizMode(env.QUIZ_REGISTRATION) !== "on") return error(404, "not_found");
      const location = {
        language: passportLanguage(locale) ?? preferredLanguage(request.headers.get("accept-language")),
        prefix: incoming.pathname.startsWith("/passport/") ? "/passport" : "",
        route,
        search: incoming.search,
      };
      const auth = createAuth(env, ctx);
      const query = url.searchParams.toString();
      const signed = url.searchParams.has("sig");
      if ((signed || route === "consent" || route === "quiz") &&
          !(await verifyOAuthQueryParams(query, (await auth.$context).secret))) {
        return error(400, "invalid_oauth_query");
      }
      const next = sameOriginNext(url.searchParams.get("next"), env.BETTER_AUTH_URL);
      if (route === "sign-in" || route === "login") {
        return signInPage(location, signed ? query : "", {
          clientId: url.searchParams.get("client_id") ?? "",
          redirectUri: url.searchParams.get("redirect_uri") ?? "",
          state: url.searchParams.get("state") ?? "",
        }, { name: env.PASSPORT_NAME, afterLoginUrl: env.PASSPORT_AFTER_LOGIN_URL }, signed ? "" : next);
      }
      const session = await auth.api.getSession({ headers: request.headers });
      if (route === "account") {
        const base = `${location.prefix}${locale ? `/${locale}` : ""}`;
        const signIn = `${base}/login?next=${encodeURIComponent(incoming.pathname + incoming.search)}`;
        if (!session) return Response.redirect(new URL(signIn, incoming).href, 302);
        const setup = url.searchParams.get("setup") === "1";
        const account = `${base}/account`;
        const back = next || afterLoginTarget(env.PASSPORT_AFTER_LOGIN_URL);
        // The offer after a first social sign-in is skipped once the user has a passkey.
        if (setup) {
          const passkeys = await env.DB.prepare('SELECT COUNT(*) AS n FROM "passkey" WHERE "userId" = ?')
            .bind(session.user.id).first<number>("n");
          if (passkeys) return Response.redirect(new URL(back || account, incoming).href, 302);
        }
        return accountPage(location, { id: session.user.id, email: session.user.email }, { setup, next: back, signIn, account, name: env.PASSPORT_NAME });
      }
      if (!session) return error(401, "unauthorized");
      if (route === "quiz") return quizPage(location, query, env.QUIZ_LEARN_BASE_URL, env.PASSPORT_NAME);
      return consentPage(location, query, url.searchParams.get("client_id") ?? "", url.searchParams.get("scope") ?? "", env.PASSPORT_NAME);
    }
  }
  if (request.method === "POST") {
    switch (path) {
      case "/v1/auth/passcode/request":
      case "/v1/auth/passcode/verify":
      case "/v1/identity/links":
      case "/v1/connect/authorize":
      case "/v1/connect/token": {
        if (path === "/v1/identity/links" && !serviceKeyOk(request.headers.get("X-Service-Key"), env.LINK_SERVICE_KEY)) {
          return error(401, "unauthorized");
        }
        const body = await jsonObject(request);
        if (!body) return error(400, "invalid_request");
        if (path === "/v1/identity/links") return linkIdentity(env.DB, env, body);
        if (path === "/v1/connect/token") return exchange(env, body);
        const auth = createAuth(env, ctx);
        if (path === "/v1/connect/authorize") return authorize(auth, env, request, body);
        return passcode(auth, request, env.BETTER_AUTH_URL, body, path === "/v1/auth/passcode/request");
      }
    }
  }
  return error(404, "not_found");
}

export default {
  async fetch(request, env, ctx) {
    try {
      return await handle(request, env, ctx);
    } catch (cause) {
      if (cause instanceof PolicyError) {
        return error(policyStatus(cause.code), cause.code);
      }
      return error(500, "internal_error");
    }
  },
} satisfies ExportedHandler<Env>;
