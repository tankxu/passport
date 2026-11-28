# 4Seas Passport

Better Auth on Cloudflare Workers and D1. Relying parties keep their own sessions and store only `sub`. Legacy `/v1/connect` clients, their callback URLs, and any quiz gate are deployment settings (`PASSPORT_CLIENTS`, `CLIENT_SECRETS`, `QUIZ_REGISTRATION`, `QUIZ_CLIENTS`). `CLIENT_SECRETS` is a Worker secret, a JSON object of client id to client secret. None of them are set in this repository.

The previous FastAPI service is in `archive/fastapi/`. The live service at `https://4seas.xyz/passport` runs on the `passport-auth` Worker.

## Local development

Run `pnpm install --frozen-lockfile`. Copy `.dev.vars.example` to `.dev.vars`, set `BETTER_AUTH_URL=http://127.0.0.1:8788` and a private `BETTER_AUTH_SECRET`, then run:

```sh
pnpm exec wrangler d1 migrations apply passport-auth --local
pnpm exec wrangler dev --port 8788
```

Run `pnpm typecheck` and `pnpm test` (`node --test src/*.test.ts src/*/*.test.ts packages/*/src/*.test.ts`) for the automated checks.

Login and consent use the [Homepage shared page header and footer](https://github.com/4seas-community/homepage/tree/main/site-chrome). Wrangler copies the pinned package assets into the Worker’s static assets during its build. Use `/passport/en/login`, `/passport/zh/login`, or `/passport/th/login` to open a specific language.

## Google and GitHub sign-in

Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GITHUB_CLIENT_ID`, and `GITHUB_CLIENT_SECRET` as encrypted secrets on the `passport-auth` Worker. Register these exact callback URLs in the corresponding provider settings:

| Provider | Production callback |
| --- | --- |
| Google | `https://4seas.xyz/passport/api/auth/callback/google` |
| GitHub | `https://4seas.xyz/passport/api/auth/callback/github` |

For local provider testing, use OAuth clients with callbacks at `http://127.0.0.1:8788/api/auth/callback/google` and `http://127.0.0.1:8788/api/auth/callback/github`. Both sign-in methods require a verified account email.

## Passkeys

An account is created only by email code, Google or GitHub. A passkey is then added to that signed-in account (`registration.requireSession` in `src/auth.ts`), so a passkey never creates an account.

- After an email-code sign-in, a user with no passkey is offered one on the same page if the device has a platform authenticator. After a first Google or GitHub sign-in, the social callback goes through `/passport/account?setup=1&next=…` for the same offer. "Maybe later" hides it on that device for 30 days. OAuth clients skip the social offer because Better Auth continues the authorization directly.
- `/passport/account` (or `/passport/<en|zh|th>/account`) lists, adds and removes passkeys. Link to it from app settings; add `?next=<same-origin URL>` to set where its "Back" link and the offer after sign-in go. Without `next` they use `PASSPORT_AFTER_LOGIN_URL`; with neither, the offer ends on the passkey settings and no "Back" link is shown. Adding a passkey needs a sign-in from the last day (Better Auth's fresh session); otherwise the page asks the user to sign in again.
- The email field offers saved passkeys in the browser's autofill (WebAuthn conditional mediation), so the passkey button is optional.

## Quiz gate for selected apps

An OAuth client can require a short quiz before its first authorization. This is off unless the deployment sets `QUIZ_REGISTRATION=on`.

**With the switch off, nothing changes.** The quiz plugin is not registered, no `/quiz` page or endpoint exists, and no quiz table or new column is read or written. This code runs on the current production schema without migration `0002`. User rows, sessions, OIDC claims, the login and consent pages, CoLiving, canteen and the legacy passcode/connect APIs behave exactly as on `main` (see `src/quiz/flow.test.ts`, which runs these flows against `main`'s schema).

**With the switch on**, anyone can still create an account by email code, Google or GitHub, and sign in with a passkey added later. When a signed-in user authorizes a client listed in `QUIZ_CLIENTS` and has not passed yet, Better Auth's `postLogin` step sends them to `/passport/quiz`. Once they pass, the authorization continues and the app gets its code. The pass is stored in the `quiz_registration` table (user, first sign-in method, time, score) and is asked for only once. Other clients never see the quiz. No OIDC claims are added: an authorization for a quiz client means the user passed.

| Variable | Meaning |
| --- | --- |
| `QUIZ_REGISTRATION` | Master switch. Only `on` enables the quiz. Anything else, or unset, is off. |
| `QUIZ_CLIENTS` | Comma-separated OAuth client IDs that require a pass. Empty means no client is gated. |
| `QUIZ_QUESTIONS`, `QUIZ_PASS_SCORE` | Optional, default 3 and 2. |
| `QUIZ_LEARN_BASE_URL` | Optional base for the bank's relative "learn more" links. |

The quiz logic is the standalone module in `packages/quiz-gate/`. `src/quiz/` holds the Better Auth plugin (`/quiz/status`, `/quiz/start`, `/quiz/submit`, all requiring a session) and the `postLogin` check.

### Rollout

1. The quiz itself needs nothing to stay off: no migration, no quiz variables, no seed. The deployment still needs `PASSPORT_CLIENTS` and `CLIENT_SECRETS` (see [Deploying](#deploying)).
2. To enable it: apply `migrations/0002_quiz_registration.sql` to the D1 database (it only creates new `quiz_*` tables), seed the bank, then set `QUIZ_REGISTRATION=on` and `QUIZ_CLIENTS=<client id>`.
3. Optional: mark the app's existing members as passed with `node scripts/import-quiz-preapproved.mjs members.txt --source <app> --remote` (emails file kept outside git). They go straight through on their first visit.
4. Register the app as an OAuth client (with `skipConsent` for first-party apps) and point it at Passport's OIDC discovery document.

The bank is never committed. Put it in `quiz/bank.local.json` or `quiz/bank.local.js` (git ignores everything in `quiz/` except the example) and run `node scripts/seed-quiz-bank.mjs quiz/bank.local.js`, adding `--remote` for production D1. See `quiz/README.md`.

## Deploying

`wrangler.jsonc` sets `keep_vars: true`, so plain variables set on the Worker survive `wrangler deploy`. Variables in `wrangler.jsonc` still overwrite the Worker's values on every deploy. Secrets are never touched by a deploy.

Set these on the Worker, not in the repository:

| Setting | Kind | Meaning |
| --- | --- | --- |
| `PASSPORT_CLIENTS` | plain variable | JSON array of legacy `/v1/connect` clients: `id`, `redirects`, optional `requires` and `provision`. |
| `CLIENT_SECRETS` | secret | JSON object of client id to that client's `client_secret`. |
| `LINK_SERVICE_KEY` | secret | Key for `POST /v1/identity/links` and for calls to `provision.url`. |
| `QUIZ_REGISTRATION`, `QUIZ_CLIENTS`, `QUIZ_LEARN_BASE_URL` | plain variables | Quiz gate, see above. Unset means off. |
| `PASSPORT_AFTER_LOGIN_URL` | plain variable | Where a bare login (no client) goes. Unset stays on the signed-in page. |
| `PASSPORT_NAME`, `SUPPORT_EMAIL`, `MAIL_LOGO_URL`, `MAIL_FOOTER` | plain variables | Mail and passkey branding. Unset uses generic Passport wording. |

A client id is part of the public contract. A client with `requires: "<other>"` gets `<id>_allowed` in its token response and the error code `<id>_requires_<other>` when the link is missing. Renaming an id changes those strings and the `client_id` the site sends, so a live site stops working.

### Upgrading a Worker that ran the per-site secret version

Earlier versions read one secret per site (`COLIVING_CLIENT_SECRET`, `CANTEEN_CLIENT_SECRET`) and had the client list in code. This version reads neither. Do the steps in order:

1. `pnpm exec wrangler secret put CLIENT_SECRETS` with `{"<id>": "<that site's current secret>", ...}`, copying each value from the old per-site secret. Keep the ids the sites already send.
2. Set `PASSPORT_CLIENTS` on the Worker with the same ids and callback URLs as before, including any `requires` and `provision`.
3. Set the quiz, after-login and branding variables you want to keep. The previous `wrangler.jsonc` set some of these; this one does not.
4. `pnpm exec wrangler deploy`.
5. Check `/healthz`, then sign in through every client once and exchange a code.
6. Only then delete the old per-site secrets.

Deploying before steps 1 and 2 makes every legacy client unknown: authorization returns 403 and code exchange returns 401.

## Local end-to-end runs

For local end-to-end runs, set `RESEND_API_URL=http://127.0.0.1:<port>/emails` in `.dev.vars` to send mail to a local capture server instead of Resend. Only loopback URLs are honored. Never set it in production.
