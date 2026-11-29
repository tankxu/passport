import assert from "node:assert/strict";
import { test } from "node:test";
import { checkRedirect, client_secret_ok, clientSecretOk, parseClientSecrets, parsePassportClients, type PassportClient } from "./clients.ts";
import { authorizeGate, hasLink, linkApp, snapshot } from "./links.ts";

const clients: PassportClient[] = [
  { id: "alpha", redirects: ["https://alpha.example/callback"] },
  {
    id: "beta",
    redirects: ["https://beta.example/callback"],
    requires: "alpha",
  },
];
const alpha = linkApp([], { sub: "user-1", app: "alpha", externalId: "resident-1" }, clients);
const betaRequest = { sub: "user-1", app: "beta", externalId: "diner-1" };
const requiresAlpha = {
  code: "beta_requires_alpha",
  message: "beta requires a alpha registration",
};

test("blocks beta authorization and linking without alpha for the same sub", () => {
  const otherUserLink = { ...alpha, user_id: "user-2" };
  assert.equal(hasLink([], "alpha"), false);
  assert.throws(() => authorizeGate("beta", [], clients), requiresAlpha);
  assert.throws(() => linkApp([otherUserLink], betaRequest, clients), requiresAlpha);
  assert.doesNotThrow(() => authorizeGate("alpha", [], clients));
});

test("allows beta authorization and linking with alpha for the same sub", () => {
  assert.equal(hasLink([alpha], "alpha"), true);
  assert.doesNotThrow(() => authorizeGate("beta", [alpha], clients));
  const beta = linkApp([alpha], { ...betaRequest, externalId: " diner-1 " }, clients);
  assert.deepEqual(beta, { user_id: "user-1", app: "beta", external_id: "diner-1" });
  assert.equal(linkApp([alpha, beta], betaRequest, clients), beta);
});

test("accepts only exact redirects registered to a known client", () => {
  assert.doesNotThrow(() => checkRedirect(clients, "alpha", "https://alpha.example/callback"));
  assert.doesNotThrow(() => checkRedirect(clients, "beta", "https://beta.example/callback"));
  assert.throws(() => checkRedirect(clients, "beta", "https://other.example/auth/callback"), {
    code: "forbidden",
    message: "redirect_uri is not registered",
  });
  assert.throws(() => checkRedirect(clients, "beta", "https://beta.example/callback/"), {
    code: "forbidden",
    message: "redirect_uri is not registered",
  });
  assert.throws(() => checkRedirect(clients, "toString", "https://beta.example/callback"), {
    code: "forbidden",
    message: "unknown client",
  });
});

test("rejects blank or missing secrets on either side", () => {
  assert.equal(client_secret_ok("", ""), false);
  assert.equal(client_secret_ok("fixture", " \t"), false);
  assert.equal(client_secret_ok(" \t", "fixture"), false);
  assert.equal(client_secret_ok("fixture", undefined), false);
});

test("rejects matching published development secrets and change-me prefixes", () => {
  assert.equal(client_secret_ok("dev-coliving-secret", " dev-coliving-secret "), false);
  assert.equal(client_secret_ok("dev-canteen-secret", "dev-canteen-secret"), false);
  assert.equal(client_secret_ok("change-me-example", "change-me-example"), false);
});

test("matches a configured secret only for the selected client", () => {
  const secrets = parseClientSecrets(JSON.stringify({ alpha: "fixture-a", beta: "fixture-b", extra: "fixture-c" }));
  assert.equal(clientSecretOk("alpha", " fixture-a ", secrets), true);
  assert.equal(clientSecretOk("alpha", "fixture-b", secrets), false);
  assert.equal(clientSecretOk("beta", "fixture-b", secrets), true);
  assert.equal(clientSecretOk("extra", "fixture-c", secrets), true);
  assert.equal(clientSecretOk("beta", "fixture-b", parseClientSecrets(JSON.stringify({ alpha: "fixture-a" }))), false);
  assert.equal(clientSecretOk("alpha", "fixture-a", parseClientSecrets(undefined)), false);
  assert.equal(clientSecretOk("alpha", "fixture-a", parseClientSecrets("{")), false);
  assert.equal(clientSecretOk("alpha", "fixture-a", parseClientSecrets("[]")), false);
  assert.equal(clientSecretOk("alpha", "fixture-a", parseClientSecrets(JSON.stringify({ alpha: 1, beta: "fixture-b" }))), false);
});

test("PASSPORT_CLIENTS is empty until configured and rejects a client that requires itself", () => {
  assert.deepEqual(parsePassportClients(undefined), []);
  assert.deepEqual(parsePassportClients("  "), []);
  assert.deepEqual(parsePassportClients(JSON.stringify([{ id: "alpha", redirects: ["https://alpha.example/callback"], secretVar: "IGNORED" }])), clients.slice(0, 1));
  assert.throws(() => parsePassportClients(JSON.stringify([{ ...clients[0], requires: "alpha" }])), /cannot require itself/);
});

test("a provision hook needs requires, and linkAs must equal it", () => {
  const provision = { url: "https://alpha.example/internal/member", linkAs: "alpha", externalIdPattern: "member:\\d+" };
  const parsed = parsePassportClients(JSON.stringify([
    clients[0],
    { ...clients[1], provision },
  ]));
  assert.deepEqual(parsed[1]?.provision, provision);
  assert.throws(() => parsePassportClients(JSON.stringify([
    { ...clients[0], provision },
  ])), /alpha has provision but no requires/);
  assert.throws(() => parsePassportClients(JSON.stringify([
    clients[0],
    { ...clients[1], provision: { ...provision, linkAs: "gamma" } },
  ])), /beta provision\.linkAs must equal requires/);
  assert.throws(() => parsePassportClients(JSON.stringify([
    clients[0],
    { ...clients[1], provision: { ...provision, externalIdPattern: "a)|(.*" } },
  ])), /externalIdPattern is not a regular expression/);
});

test("rejects both kinds of external ID conflict", () => {
  assert.throws(() => linkApp([alpha], { sub: "user-2", app: "alpha", externalId: "resident-1" }, clients), {
    code: "conflict",
    message: "external id already linked to another sub",
  });
  assert.throws(() => linkApp([alpha], { sub: "user-1", app: "alpha", externalId: "resident-2" }, clients), {
    code: "conflict",
    message: "this sub is already linked to another id in that app",
  });
});

test("rejects unknown apps and blank external IDs", () => {
  assert.throws(() => linkApp([], { ...betaRequest, app: "unknown" }, clients), {
    code: "not_found",
    message: "unknown app",
  });
  assert.throws(() => linkApp([], { ...betaRequest, externalId: " " }, clients), {
    code: "not_found",
    message: "external_id required",
  });
});

test("builds a sorted identity snapshot scoped to the Better Auth ID", () => {
  const user = { id: "user-1", email: "user@example.test", emailVerified: false, name: "Test User" };
  const otherUserLink = { ...alpha, user_id: "user-2" };
  const beta = linkApp([alpha], betaRequest, clients);
  assert.deepEqual(snapshot(user, [otherUserLink, alpha, beta], clients), {
    sub: "user-1",
    email: "user@example.test",
    email_verified: false,
    display_name: "Test User",
    apps: ["alpha", "beta"],
    beta_allowed: true,
  });
  assert.equal(snapshot(user, [otherUserLink], clients).beta_allowed, false);
});
