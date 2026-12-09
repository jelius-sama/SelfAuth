# SelfAuth Frontend ↔ Server API Contract

Status: **draft v0.1**. This is what the SolidJS client (`pages/*.tsx`, `pages/_shared.tsx`) already implements and expects. The server does not exist yet, so anything here is the target for the server work. Where the client is lenient or strict, that is stated explicitly.

Scope: the *interface*. The client is only UI. Every security decision (credential checks, rate limits, blocks, step-up policy, redirect allowlist) belongs to the server. The client validates response *shape* only.

---

## 1. Conventions

| Item | Value |
|---|---|
| Base path | `/_selfauth/api` (reserved; never forwarded upstream) |
| Transport | HTTPS only. The PoW solver uses `crypto.subtle`, which needs a secure context |
| Format | Request and response bodies are UTF-8 JSON, `Content-Type: application/json` |
| Credentials | Client sends every request with `credentials: "include"` (cookies attached) |
| HTTP status | **The client ignores it and branches on the JSON body only.** Use meaningful statuses anyway (200 / 401 / 403 / 429) but *always* return a valid JSON body, including on rejects |
| Unparseable or unknown body | Client sends the user to `/error` with a generic message |
| Network failure | Client stays on the current page and shows an inline "can't reach SelfAuth" message |

### Cookies

| Cookie | Purpose | Lifetime | Required flags |
|---|---|---|---|
| `selfauth_flow` | Identifies the in-progress sign-in (the "flow") from `/sign-in` until it completes | Short (suggest 10 min) | `Secure`, `SameSite=Lax`, `Path=/`. `HttpOnly` recommended (see below) |
| `selfauth_auth` | The SSO session. Set once the flow completes | Server policy | `Secure`, `HttpOnly`, `SameSite=Lax`, `Domain=.jelius.dev` so every service host receives it |

- Cookie values are opaque 256-bit random tokens. The server stores only a SHA-256 hash (`token_hash` in the schema).
- **Flow value and the OTP hidden field.** The client's OTP form carries a hidden `flow` field, populated by reading the `selfauth_flow` cookie from JS. If the cookie is `HttpOnly` (recommended) JS cannot read it, so the server must **also echo the value as `flow` in the accept response**. The client then uses that. Both are sent on later requests: the cookie automatically, and `flow` in the body of `/otp` and `/pow`. The server must accept either source and, if both are present, require them to match.
- If the cookie name differs, change `FLOW_COOKIE` in `pages/_shared.tsx`.

---

## 2. Response model

Every POST endpoint returns the same union, called `AuthResponse`.

```ts
type AuthResponse =
  | { status: "accept"; next: "otp"; otp?: { hint?: string }; flow?: string }
  | { status: "accept"; next: "pow"; pow: PowChallenge; flow?: string }
  | { status: "accept"; next: "done"; redirect: string }
  | { status: "reject"; reason: "generic" | "blocked"; message?: string; reference?: string };

type PowChallenge = {
  algorithm: "sha256";   // only value the client supports
  challenge: string;     // opaque, server-issued
  difficulty: number;    // integer, 0..40 (client rejects anything outside)
};
```

### Field notes

| Field | Meaning |
|---|---|
| `next` | What the client must do next (see table below) |
| `otp.hint` | Optional line shown under the OTP title, e.g. "Open your authenticator app". Plain text, rendered as text (never HTML) |
| `flow` | Echo of the flow token, required if `selfauth_flow` is `HttpOnly` |
| `redirect` | Absolute `http(s)` URL or same-origin path to send the user to. Server must only emit hosts it owns/allowlists. The client only blocks non-http(s) schemes |
| `message` | Optional text shown on `/error` or `/blocked`. Plain text. Do not leak whether a username exists |
| `reference` | Optional short ID shown to the user ("quote this to the administrator"). Should match an audit record |

### Client behaviour per response

| Response | Client action |
|---|---|
| `accept` + `next:"otp"` | Navigate to `/otp` |
| `accept` + `next:"pow"` | Store `pow` in `sessionStorage`, navigate to `/pow` |
| `accept` + `next:"done"` | `window.location.replace(redirect)` (full page load) |
| `reject` + `reason:"generic"` | Navigate to `/error` (shows `message`/`reference` if present) |
| `reject` + `reason:"blocked"` | Navigate to `/blocked` (no retry action offered) |
| anything else | Navigate to `/error` |

Note: with the current design a wrong password or wrong OTP is a `generic` reject, which lands on `/error` with a "Try again" link to `/`. See open question Q1.

---

## 3. Endpoints

### 3.1 `POST /_selfauth/api/sign-in`

Step 1.2 / 1.3. Verifies credentials, creates the flow, sets `selfauth_flow`.

Request:

```json
{ "username": "jelius", "password": "••••••••" }
```

- `username` is trimmed by the client. The server should treat it case-insensitively and accept the user's email as well if desired.
- The server derives the target service from the `Host` header (and whatever original URL it captured when it intercepted the request). The client sends no target.

Responses (all as `AuthResponse`):

| Situation | Body |
|---|---|
| Credentials OK, service needs PoW | `{"status":"accept","next":"pow","pow":{…},"flow":"…"}` |
| Credentials OK, service needs OTP (and PoW already satisfied or not required) | `{"status":"accept","next":"otp","flow":"…"}` |
| Credentials OK, nothing more needed | `{"status":"accept","next":"done","redirect":"https://tv.jelius.dev/"}` and `Set-Cookie: selfauth_auth=…` |
| Wrong credentials, unknown user, disabled user | `{"status":"reject","reason":"generic"}`. Must be indistinguishable between these cases (no user enumeration) |
| IP/user hard-blocked | `{"status":"reject","reason":"blocked","reference":"…"}` |

### 3.2 `POST /_selfauth/api/pow`

Step "PoW": returns the solution.

Request:

```json
{ "flow": "<flow token>", "challenge": "<challenge string>", "nonce": "5768" }
```

- `nonce` is a **string** containing a non-negative decimal integer.
- Cookie `selfauth_flow` is also sent. Responses: any `AuthResponse`. After a valid solution the next step can be `otp` or `done`, then follow section 2 again.
- Invalid, expired, replayed, or wrong-flow solution: `reject` / `generic` (or `blocked` if abuse policy says so).

### 3.3 `GET /_selfauth/api/pow`

Re-issues the **current** pending challenge for the flow. Used only when `/pow` is opened without a challenge in the browser's `sessionStorage` (page reload, direct visit).

Response when a PoW is pending:

```json
{ "pow": { "algorithm": "sha256", "challenge": "…", "difficulty": 20 } }
```

(The client also accepts the bare `PowChallenge` object, but `{ "pow": … }` is the contract.) When there is no pending PoW, return any non-challenge JSON, for example a `reject`. The client shows "SelfAuth didn't provide a challenge" with a "Start over" link.

Server note: returning the same unsolved challenge on repeated GETs (until expiry) avoids letting a client farm challenges.

### 3.4 `POST /_selfauth/api/otp`

Request:

```json
{ "code": "123456", "flow": "<flow token>" }
```

- `code` has all whitespace removed by the client. Digits only is expected but the client does not enforce a length (field `maxlength` is 12).
- Responses: any `AuthResponse`, typically `done` on success.

---

## 4. Proof-of-work specification

The client and server must agree on this exactly.

- **Hash:** SHA-256.
- **Input:** the UTF-8 bytes of the string `"<challenge>:<nonce>"` (challenge, a colon, the nonce as decimal digits, no padding, no newline).
- **Success condition:** the digest has at least `difficulty` leading zero **bits**.
- **Search:** the client tries nonces `0, 1, 2, …` in order and returns the first that works.
- **Difficulty range:** the client treats `difficulty` outside `0..40` as invalid. Practical values are roughly 16 to 24; expected work is `2^difficulty` hashes, and the browser manages on the order of tens of thousands per second.

Server verification: recompute the hash, check the challenge was issued for **this flow**, is unexpired, and has not been solved before (single use).

**Test vector** (difficulty 12):

| challenge | nonce | SHA-256 of `selfauth-test-vector:5768` |
|---|---|---|
| `selfauth-test-vector` | `5768` | `0005cef302a863e11a9ced42374709421eb5c152c82c76261e8eeb79d63fd044` |

(Nonces 0 to 5767 do not satisfy 12 leading zero bits; 5768 is the first.)

---

## 5. Flow state machine (server side)

```
            sign-in OK                  pow OK                   otp OK
 (none) ───────────────▶ pending ───────────────▶ pending ───────────────▶ complete ──▶ Set-Cookie selfauth_auth
                            │  needs pow?            │ needs otp?              │
                            │  needs otp?            ▼                         ▼
                            ▼                      next:"otp"             next:"done"
                         next:"pow" | "otp" | "done"
 any step: failure ──▶ failed   (reject/generic)    abuse ──▶ blocked (reject/blocked)
```

Required steps come from the service resolved from `Host` (e.g. the admin dashboard host requires PoW and/or OTP; Jellyfin may require neither). An existing valid `selfauth_auth` session may still need a **step-up** for a stricter host. That uses the same endpoints and the same flow mechanics, and the result is recorded per session and service (`session_stepups`).

---

## 6. What the server must own (the client cannot)

- Password verification (Argon2id), constant-time comparisons, identical responses for unknown vs wrong credentials.
- Rate limiting, soft lockout, and hard blocks (the source of `reason:"blocked"`).
- TOTP verification with replay protection (reject a time step already used).
- Flow expiry, single-use challenges, binding challenge → flow → user.
- CSRF: cookies are `SameSite=Lax` and bodies are JSON, but also check `Origin`/`Host` on the POST endpoints and require `Content-Type: application/json`.
- Redirect allowlist: only emit `redirect` values for hosts in the `services` table.
- Audit logging for every outcome (`auth_events`).

---

## 7. Routing and serving requirements

1. **Reserved paths.** `/_selfauth/*` is handled by SelfAuth and never proxied.
2. **UI routes** `/`, `/otp`, `/pow`, `/error`, `/blocked` must serve the SPA's `index.html` (SPA fallback) **only when SelfAuth is answering as the gateway** (unauthenticated or in-flow). Authenticated requests on a service host must go to the upstream, otherwise `/error` etc. collide with the service's own routes.
3. **Static assets.** `index.html` currently references `./styles.css` and `./main.js`, and esbuild emits lazy chunks to `chunks/`. These are relative, so a deep route breaks them and they can collide with upstream paths. Recommended: serve everything under `/_selfauth/static/` and change the `index.html` links, the esbuild `--public-path`, and the `<script>` tag accordingly. (Frontend change, tell me when you pick the prefix.)
4. **CSP.** The PoW solver runs in an inline `Blob` worker, so the policy needs `worker-src blob:` (plus `script-src 'self'`, `style-src 'self'`, `connect-src 'self'`). No external fonts or scripts are loaded.
5. **Cache.** `Cache-Control: no-store` on all `/_selfauth/api/*` responses.

---

## 8. Storage mapping

See `migrations/` (SQLite, STRICT tables, unix-epoch integers).

| Concept | Table |
|---|---|
| Users (seeded/upserted from the config file at boot, extra users allowed) | `users` |
| Per-host routing and policy (PoW/OTP required, difficulty, step-up TTL) | `services`, `user_services` |
| SSO sessions and step-up grants | `sessions`, `session_stepups` |
| In-progress sign-in and PoW challenges | `auth_flows`, `pow_challenges` |
| Hard blocks and audit trail | `blocks`, `auth_events` |
| Internal API keys | `api_keys`, `api_key_services` |

---

## 9. Open questions (decide before implementing)

- **Q1: soft rejects.** Today any wrong password or OTP code ends on `/error`. If you want an in-place retry on the form, add `{"status":"reject","reason":"invalid","message":"…"}`. The client would then show the message inline on `/` or `/otp` instead of navigating away. Needs a client change.
- **Q2: PoW difficulty source.** Per service (`services.pow_difficulty`) with an optional bump after failed attempts?
- **Q3: OTP length / method.** Fixed 6-digit TOTP assumed. If recovery codes are wanted, add a table and a toggle on `/otp`.
- **Q4: flow token cookie scope.** Host-only (default) vs `Domain=.jelius.dev`. Host-only is tighter; the `selfauth_auth` cookie is the one that must be parent-domain.
