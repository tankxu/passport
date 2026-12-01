// Passkeys are added only to an account that is already signed in, from the account
// page or the offer after sign-in. Runs the Worker on an in-memory SQLite D1.
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { Script } from "node:vm";
import worker from "./index.ts";
import type { Env } from "./auth.ts";
import { sameOriginNext } from "./next.ts";
import { accountPage, consentPage, signInPage } from "./pages.ts";
import { SqliteD1 } from "./testing/sqlite-d1.ts";
import { ORIGIN, runSignInPage } from "./testing/sign-in-page.ts";

const SITE = "http://127.0.0.1:8788";
let mails: { to: string; text: string }[] = [];
const realFetch = globalThis.fetch;
before(() => {
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url !== "https://api.resend.com/emails") throw new Error(`unexpected network call to ${url}`);
    const body = JSON.parse(String(init?.body));
    mails.push({ to: body.to[0], text: body.text });
    return Response.json({ id: `test-${mails.length}` });
  }) as typeof fetch;
});
after(() => {
  globalThis.fetch = realFetch;
});

function setup() {
  mails = [];
  const d1 = SqliteD1.migrated();
  const pending: Promise<unknown>[] = [];
  const env: Env = {
    DB: d1.asD1(),
    ENVIRONMENT: "test",
    EMAIL_BACKEND: "resend",
    RESEND_API_KEY: "re_test_not_a_real_key",
    BETTER_AUTH_URL: SITE,
    BETTER_AUTH_SECRET: "integration-test-secret-0123456789abcdef",
    MAIL_FROM: "Passport Test <no-reply@example.test>",
  };
  const ctx = { waitUntil: (p: Promise<unknown>) => void pending.push(p), passThroughOnException() {}, props: {} } as unknown as ExecutionContext;
  const jar = new Map<string, string>();
  async function request(path: string, body?: unknown) {
    const response = await worker.fetch(new Request(SITE + path, {
      method: body === undefined ? "GET" : "POST",
      redirect: "manual",
      headers: {
        Accept: "application/json",
        Origin: SITE,
        "CF-Connecting-IP": "198.51.100.7",
        ...(body === undefined ? {} : { "Content-Type": "application/json" }),
        ...(jar.size ? { Cookie: [...jar].map(([k, v]) => `${k}=${v}`).join("; ") } : {}),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    }) as never, env, ctx);
    await Promise.all(pending.splice(0));
    for (const cookie of response.headers.getSetCookie()) {
      const [pair] = cookie.split(";");
      const index = pair.indexOf("=");
      jar.set(pair.slice(0, index).trim(), pair.slice(index + 1).trim());
    }
    return { status: response.status, text: await response.text(), location: response.headers.get("location") };
  }
  async function signIn(email: string) {
    assert.equal((await request("/api/auth/email-otp/send-verification-otp", { email, type: "sign-in" })).status, 200);
    const code = /\b(\d{6})\b/.exec(mails.at(-1)!.text)![1];
    const signedIn = await request("/api/auth/sign-in/email-otp", { email, otp: code });
    assert.equal(signedIn.status, 200, signedIn.text);
    return JSON.parse(signedIn.text).user as { id: string };
  }
  function addPasskey(userId: string) {
    d1.sqlite.prepare(`INSERT INTO "passkey" (id, name, publicKey, userId, credentialID, counter, deviceType, backedUp)
      VALUES ('pk-1', 'Mac', 'key', ?, 'cred-1', 0, 'multiDevice', 1)`).run(userId);
  }
  return { request, signIn, addPasskey };
}

test("a passkey cannot be registered without signing in first", async () => {
  const { request } = setup();
  const options = await request("/passport/api/auth/passkey/generate-register-options");
  assert.equal(options.status, 401, options.text);
  const verify = await request("/passport/api/auth/passkey/verify-registration", { response: {} });
  assert.equal(verify.status, 401, verify.text);
});

test("a signed-in user gets registration options for their own account", async () => {
  const { request, signIn } = setup();
  const user = await signIn("member@example.test");
  const options = await request("/passport/api/auth/passkey/generate-register-options");
  assert.equal(options.status, 200, options.text);
  const json = JSON.parse(options.text);
  assert.equal(json.user.name, "member@example.test");
  assert.equal(json.rp.id, "127.0.0.1");
  assert.ok(json.challenge);
  assert.ok(user.id);
});

test("the account page sends anonymous visitors to sign in and back", async () => {
  const { request } = setup();
  const response = await request("/passport/zh/account");
  assert.equal(response.status, 302);
  assert.equal(response.location, `${SITE}/passport/zh/login?next=%2Fpassport%2Fzh%2Faccount`);
});

test("the account page lists passkeys for the signed-in user", async () => {
  const { request, signIn } = setup();
  await signIn("member@example.test");
  const response = await request("/passport/en/account");
  assert.equal(response.status, 200);
  assert.match(response.text, /<h1>Passkeys<\/h1>/);
  assert.match(response.text, /Signed in as member@example\.test/);
  assert.match(response.text, /id="passkey-add"/);
});

test("the offer after a social sign-up is skipped once the user has a passkey", async () => {
  const { request, signIn, addPasskey } = setup();
  const user = await signIn("member@example.test");
  const offer = await request(`/passport/account?setup=1&next=${encodeURIComponent("/passport/login?client_id=coliving")}`);
  assert.equal(offer.status, 200);
  assert.match(offer.text, /id="passkey-offer" class="offer">/);
  addPasskey(user.id);
  const skipped = await request(`/passport/account?setup=1&next=${encodeURIComponent("/passport/login?client_id=coliving")}`);
  assert.equal(skipped.status, 302);
  assert.equal(skipped.location, `${SITE}/passport/login?client_id=coliving`);
  const offSite = await request(`/passport/account?setup=1&next=${encodeURIComponent("https://evil.example/")}`);
  // With no after-login URL configured, an off-site next ends on the passkey settings.
  assert.equal(offSite.location, `${SITE}/passport/account`);
});

test("return addresses must stay on the issuer's origin", () => {
  const issuer = "https://4seas.xyz/passport";
  assert.equal(sameOriginNext("/passport/account", issuer), "https://4seas.xyz/passport/account");
  assert.equal(sameOriginNext("https://4seas.xyz/coliving/en/profile", issuer), "https://4seas.xyz/coliving/en/profile");
  assert.equal(sameOriginNext("//evil.example/x", issuer), "");
  assert.equal(sameOriginNext("https://evil.example/", issuer), "");
  assert.equal(sameOriginNext("javascript:alert(1)", issuer), "");
  assert.equal(sameOriginNext("blob:https://4seas.xyz/0000", issuer), "");
  assert.equal(sameOriginNext(null, issuer), "");
});

test("every page script is valid JavaScript", async () => {
  const location = { language: "en" as const, prefix: "/passport", route: "account", search: "" };
  const pages = [
    signInPage({ ...location, route: "login" }, "", { clientId: "", redirectUri: "", state: "" }, {}, "/passport/account"),
    accountPage(location, { id: "u1", email: "a@example.test" }, { setup: false, next: "", signIn: "/passport/login", account: "/passport/account" }),
    accountPage(location, { id: "u1", email: "a@example.test" }, { setup: true, next: "", signIn: "/passport/login", account: "/passport/account" }),
  ];
  for (const response of pages) {
    const html = await response.text();
    const script = html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/)?.[1];
    assert.ok(script);
    assert.doesNotThrow(() => new Script(script));
  }
});

const NO_LEGACY = { clientId: "", redirectUri: "", state: "" };
type FakePage = Awaited<ReturnType<typeof runSignInPage>>;
/** Drives the fake card from the email step to a submitted 6-digit code. */
async function emailSignIn(page: FakePage, email: string, code: string) {
  await page.flush();
  page.setEmail(email);
  page.submitEmail();
  await page.flush();
  page.setCode(code);
  await page.flush();
}

test("legacy sign-in returns to the app without offering a passkey", async () => {
  const page = await runSignInPage({
    query: "",
    legacy: { clientId: "coliving", redirectUri: "https://app.example/cb", state: "s1" },
    routes: {
      "/api/auth/get-session": { payload: {} },
      "/api/auth/email-otp/send-verification-otp": { payload: {} },
      "/api/auth/sign-in/email-otp": { payload: { user: { id: "u1" } } },
      "/v1/connect/authorize": { payload: { redirect_to: "https://app.example/cb?code=abc&state=s1" } },
    },
  });
  await page.flush();
  page.setEmail("a@example.test");
  page.submitEmail();
  await page.flush();
  assert.equal(page.el("#sent-to").textContent, "a@example.test");
  page.setCode("123456");
  await page.flush();
  const authorize = page.calls.filter((c) => c.url.includes("/v1/connect/authorize"));
  assert.equal(authorize.length, 1);
  assert.equal(authorize[0].method, "POST");
  assert.deepEqual(authorize[0].body, { client_id: "coliving", redirect_uri: "https://app.example/cb", state: "s1" });
  assert.deepEqual(page.navigate, ["https://app.example/cb?code=abc&state=s1"]);
  // The offer never runs: no passkey listing, and /get-session only for the startup check.
  assert.ok(!page.calls.some((c) => c.url.includes("/passkey/list-user-passkeys")));
  assert.equal(page.calls.filter((c) => c.url.includes("/api/auth/get-session")).length, 1);
  assert.equal(page.el("#passkey-offer").hidden, true);
});

test("an oauth sign-in redirects to the client without offering a passkey", async () => {
  const query = "client_id=coliving&response_type=code";
  const page = await runSignInPage({
    query,
    routes: {
      "/api/auth/email-otp/send-verification-otp": { payload: {} },
      "/api/auth/sign-in/email-otp": { payload: { redirect: true, url: "https://rp.example/cb?code=x" } },
    },
  });
  await emailSignIn(page, "a@example.test", "123456");
  const signIn = page.calls.find((c) => c.url.includes("/sign-in/email-otp"))!;
  assert.equal(signIn.body.oauth_query, query);
  assert.deepEqual(page.navigate, ["https://rp.example/cb?code=x"]);
  assert.ok(!page.calls.some((c) => c.url.includes("/passkey/list-user-passkeys") || c.url.includes("/api/auth/get-session")));
  assert.equal(page.el("#passkey-offer").hidden, true);
});

test("a plain sign-in with no passkeys offers one and finishes after \"later\"", async () => {
  const page = await runSignInPage({
    query: "",
    legacy: NO_LEGACY,
    next: "/passport/en/profile",
    routes: {
      "/api/auth/email-otp/send-verification-otp": { payload: {} },
      "/api/auth/sign-in/email-otp": { payload: { user: { id: "u1" } } },
      "/api/auth/get-session": { payload: { user: { id: "u1" } } },
      "/api/auth/passkey/list-user-passkeys": { payload: [] },
    },
  });
  await emailSignIn(page, "a@example.test", "123456");
  assert.equal(page.el("#passkey-offer").hidden, false);
  assert.deepEqual(page.navigate, []);
  page.el("#offer-later").fire("click");
  await page.flush();
  assert.deepEqual(page.navigate, ["/passport/en/profile"]);
});

test("the social sign-in callbackURL follows the kind of sign-in", async () => {
  const social = { "/api/auth/sign-in/social": { payload: { url: "https://provider.example/oauth" } } };
  // Legacy request: finish right back on this page.
  const legacy = await runSignInPage({
    query: "",
    legacy: { clientId: "coliving", redirectUri: "https://app.example/cb", state: "s1" },
    href: `${ORIGIN}/passport/login?client_id=coliving`,
    routes: { "/api/auth/get-session": { payload: {} }, ...social },
  });
  await legacy.flush();
  legacy.clickSocial("google");
  await legacy.flush();
  let call = legacy.calls.find((c) => c.url.includes("/sign-in/social"))!;
  assert.equal(call.body.provider, "google");
  assert.equal(call.body.callbackURL, `${ORIGIN}/passport/login?client_id=coliving`);
  assert.equal(call.body.disableRedirect, true);
  assert.deepEqual(legacy.navigate, ["https://provider.example/oauth"]);

  // Plain sign-in with a next URL: the account page offers a passkey first.
  const withNext = await runSignInPage({ query: "", legacy: NO_LEGACY, next: `${ORIGIN}/x`, routes: { ...social } });
  await withNext.flush();
  withNext.clickSocial("github");
  await withNext.flush();
  call = withNext.calls.find((c) => c.url.includes("/sign-in/social"))!;
  assert.ok(call.body.callbackURL.startsWith(`/passport/en/account?setup=1&next=${encodeURIComponent(`${ORIGIN}/x`)}`));

  // Plain sign-in with nowhere to go: the next param stays empty.
  const bare = await runSignInPage({ query: "", legacy: NO_LEGACY, routes: { ...social } });
  await bare.flush();
  bare.clickSocial("google");
  await bare.flush();
  call = bare.calls.find((c) => c.url.includes("/sign-in/social"))!;
  assert.equal(call.body.callbackURL, "/passport/en/account?setup=1&next=");
});

test("a stale send reply does not overwrite a newer email", async () => {
  let resolveA!: (value: unknown) => void;
  const gateA = new Promise((resolve) => { resolveA = resolve; });
  const page = await runSignInPage({
    query: "",
    legacy: NO_LEGACY,
    routes: {
      "/api/auth/email-otp/send-verification-otp": (call) =>
        call.body.email === "a@example.test" ? gateA.then(() => ({ payload: {} })) : { payload: {} },
      "/api/auth/sign-in/email-otp": { payload: { user: { id: "u1" } } },
      "/api/auth/get-session": { payload: { user: { id: "u1" } } },
      "/api/auth/passkey/list-user-passkeys": { payload: [{ id: "pk-1" }] },
    },
  });
  await page.flush();
  page.setEmail("a@example.test");
  page.submitEmail(); // held pending
  await page.flush();
  page.el("#change-email").fire("click");
  page.setEmail("b@example.test");
  page.submitEmail();
  await page.flush();
  assert.equal(page.el("#sent-to").textContent, "b@example.test");
  resolveA(null); // the stale reply for A arrives last
  await page.flush();
  assert.equal(page.el("#sent-to").textContent, "b@example.test");
  page.setCode("654321");
  await page.flush();
  const verify = page.calls.find((c) => c.url.includes("/sign-in/email-otp"))!;
  assert.equal(verify.body.email, "b@example.test");
  assert.equal(verify.body.otp, "654321");
});

test("consent returns to a native app only at the authorization's own redirect_uri", async () => {
  const location = { language: "en" as const, prefix: "/passport", route: "consent", search: "" };
  const query = new URLSearchParams({ client_id: "pilothouse-macos", redirect_uri: "dev.pilothouse.passport:/callback", state: "s", sig: "x" }).toString();
  for (const [url, allowed] of [
    ["dev.pilothouse.passport:/callback?code=c&state=s", true],
    ["dev.other.app:/callback?code=c&state=s", false],
    ["dev.pilothouse.passport:/callback-other?code=c", false],
    ["javascript:alert(1)//dev.pilothouse.passport:/callback", false],
    ["https://rp.example/cb?code=c", true],
  ] as const) {
    const page = await runSignInPage({
      page: consentPage(location, query, "pilothouse-macos", "openid"),
      routes: { "/oauth2/consent": { payload: { redirect: true, url } } },
    });
    page.submitConsent("allow");
    await page.flush();
    assert.deepEqual(page.navigate, allowed ? [url] : [], url);
  }
});
