// A minimal fake browser that executes the sign-in page's inline script under node:vm.
import { createContext, Script } from "node:vm";
import { signInPage } from "../pages.ts";

export const ORIGIN = "https://4seas.xyz";
export type RecordedCall = { url: string; method: string; body: any };
type RouteResult = { status?: number; payload?: unknown };
type Route = RouteResult | Promise<RouteResult> | ((call: RecordedCall) => RouteResult | Promise<RouteResult>);

class Stub {
  dataset: Record<string, string> = {};
  attrs: Record<string, string> = {};
  listeners: Record<string, ((event: any) => void)[]> = {};
  hidden = false;
  disabled = false;
  textContent = "";
  value = "";
  addEventListener(type: string, fn: (event: any) => void) { (this.listeners[type] ??= []).push(fn); }
  setAttribute(name: string, value: string) { this.attrs[name] = value; if (name === "hidden") this.hidden = true; }
  focus() {}
  requestSubmit(submitter?: Stub) { this.fire("submit", { submitter: submitter ?? this }); }
  fire(type: string, event: any = {}) { event.preventDefault ??= () => {}; for (const fn of this.listeners[type] ?? []) fn(event); }
}

const SELECTORS = ["#status", ".passport-card", "#sign-in-methods", "#passkey-offer", "#offer-create",
  "#offer-later", "#request-code", "#verify-code", "#email", "#code", "#verify", "#sent-to", "#resend",
  "#change-email", "#other-methods", ".intro h1", ".intro .sub", "#passkey", "#consent"];

const unescapeHtml = (value: string) =>
  value.replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");

/** Renders signInPage, extracts its inline <script> and runs it against a fake document/window/fetch. */
export async function runSignInPage(options: {
  query?: string; legacy?: { clientId: string; redirectUri: string; state: string };
  brand?: { name?: string; afterLoginUrl?: string }; next?: string; href?: string;
  routes: Record<string, Route>;
  /** Another page to run instead of the sign-in page (e.g. consentPage). */
  page?: Response;
}) {
  const query = options.query ?? "";
  const legacy = options.legacy ?? { clientId: "", redirectUri: "", state: "" };
  const href = options.href ?? `${ORIGIN}/passport/login`;
  const location = { language: "en" as const, prefix: "/passport", route: "login", search: "" };
  const html = await (options.page ?? signInPage(location, query, legacy, options.brand ?? {}, options.next ?? "")).text();
  const script = html.match(/<script nonce="[^"]+">([\s\S]*?)<\/script>/)?.[1];
  if (!script) throw new Error("sign-in page has no inline script");
  const mainTag = html.match(/<main class="passport-card"[^>]*>/)?.[0] ?? "";
  const dataset: Record<string, string> = {};
  for (const match of mainTag.matchAll(/data-([a-z-]+)="([^"]*)"/g)) {
    dataset[match[1].replace(/-([a-z])/g, (_m, c: string) => c.toUpperCase())] = unescapeHtml(match[2]);
  }
  const els: Record<string, Stub> = {};
  for (const sel of SELECTORS) {
    const stub = new Stub();
    const tag = sel.startsWith("#") ? html.match(new RegExp(`<[^>]*id="${sel.slice(1)}"[^>]*>`))?.[0] ?? "" : "";
    if (/\shidden[\s>]/.test(tag)) stub.hidden = true;
    els[sel] = stub;
  }
  els[".passport-card"].dataset = dataset;
  const social = [new Stub(), new Stub()];
  social[0].dataset.provider = "google";
  social[1].dataset.provider = "github";

  const calls: RecordedCall[] = [];
  const navigate: string[] = [];
  const nav = (target: unknown) => void navigate.push(String(target));
  const fakeFetch = async (url: unknown, init?: { method?: string; body?: string }) => {
    const call: RecordedCall = { url: String(url), method: init?.method ?? "GET", body: init?.body ? JSON.parse(init.body) : undefined };
    calls.push(call);
    for (const [key, route] of Object.entries(options.routes)) {
      if (!call.url.includes(key)) continue;
      const result = typeof route === "function" ? await route(call) : await route;
      return Response.json(result.payload ?? {}, { status: result.status ?? 200 });
    }
    throw new Error(`unexpected fetch ${call.method} ${call.url}`);
  };
  const publicKeyCredential = {
    parseCreationOptionsFromJSON: (o: unknown) => o, parseRequestOptionsFromJSON: (o: unknown) => o,
    isUserVerifyingPlatformAuthenticatorAvailable: async () => true, isConditionalMediationAvailable: async () => false,
  };
  const storage = new Map<string, string>();
  new Script(script).runInContext(createContext({
    window: { location: { href, origin: ORIGIN, assign: nav, replace: nav }, PublicKeyCredential: publicKeyCredential },
    document: {
      querySelector: (sel: string) => els[sel] ?? null,
      querySelectorAll: (sel: string) => (sel === "[data-provider]" ? social : []),
    },
    navigator: { userAgent: "FakeBrowser/1.0", maxTouchPoints: 0, credentials: { create: async () => null, get: async () => null } },
    localStorage: {
      getItem: (key: string) => storage.get(key) ?? null,
      setItem: (key: string, value: string) => void storage.set(key, String(value)),
      removeItem: (key: string) => void storage.delete(key),
    },
    fetch: fakeFetch,
    PublicKeyCredential: publicKeyCredential,
    URL,
    URLSearchParams,
    AbortController,
    setInterval: () => 1,
    clearInterval: () => {},
  }));

  const sendButton = new Stub();
  return {
    calls, navigate, el: (sel: string) => els[sel],
    flush: async () => { for (let i = 0; i < 8; i++) await new Promise((r) => setTimeout(r, 0)); },
    setEmail: (email: string) => { els["#email"].value = email; },
    submitEmail: () => els["#request-code"].fire("submit", { submitter: sendButton }),
    setCode: (code: string) => { els["#code"].value = code; els["#code"].fire("input"); },
    clickSocial: (provider: string) => social.find((b) => b.dataset.provider === provider)!.fire("click"),
    submitConsent: (value: string) => els["#consent"].fire("submit", { submitter: Object.assign(new Stub(), { value }) }),
  };
}
