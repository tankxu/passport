// Passkeys are added only to an account that is already signed in, from the account
// page or the offer after sign-in. Runs the Worker on an in-memory SQLite D1.
import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { Script } from "node:vm";
import worker from "./index.ts";
import type { Env } from "./auth.ts";
import { sameOriginNext } from "./next.ts";
import { accountPage, signInPage } from "./pages.ts";
import { SqliteD1 } from "./testing/sqlite-d1.ts";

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
