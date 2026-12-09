# SelfAuth v2 — Authoritative Server-Side Contract & Wire Transcripts

Generated: `2026-12-09 16:16:03 UTC` from live server at `http://localhost:8080`

> **PRECEDENCE & AUTHORITY NOTICE (READ FIRST)**
>
> This document describes the **actual, implemented SelfAuth v2 backend** and takes **absolute precedence** over any earlier frontend draft (including `draft v0.1`), assumptions, or existing client code in `lib/web`.
>
> If any route, JSON field name, cookie rule, or redirect query parameter in the frontend conflicts with this document, **update the frontend to match this document — do not revert changes back to older drafts**.

---

## 1. Critical Changes vs. Earlier Frontend Draft (`draft v0.1`)

| Area | Old Draft / Assumption | Authoritative Server Behaviour (v2) |
|---|---|---|
| **Architecture** | SelfAuth acts as an HTTP reverse proxy / gateway | **Caddy is the gateway** using `forward_auth`. SelfAuth never proxies upstream traffic. |
| **Sign-in payload key** | `{"username": "...", "password": "..."}` | **MUST send `"email"`**: `{"email": "...", "password": "..."}`. Sending `"username"` returns HTTP `400`. *(Server matches either `users.email` or `users.username` against the `"email"` value, but the JSON key is strictly `"email"`.)* |
| **SPA route prefix** | `/`, `/pow`, `/otp`, `/error`, `/blocked` | Mounted strictly under **`/_selfauth/*`**: `/_selfauth/`, `/_selfauth/pow`, `/_selfauth/otp`, `/_selfauth/error`, `/_selfauth/blocked` (plus `/_selfauth`). |
| **Static asset prefix** | `./styles.css`, `./main.js`, `./chunks/*` | Mounted automatically at **`/_selfauth/static/*`** (e.g. `/_selfauth/static/main.js`, `/_selfauth/static/styles.css`, `/_selfauth/static/chunks/...`). Point `index.html` and esbuild `--public-path` to `/_selfauth/static/`. |
| **Validation endpoint** | Implicit gateway interception | `GET /_selfauth/api/validate` (called by Caddy `forward_auth`, not by the SPA). |
| **Logout endpoint** | Not specified | `POST /_selfauth/api/logout` (supports empty body or `{"scope": "current" \| "all"}`). |
| **OTP mechanism** | TOTP (authenticator app) | **Email OTP** (6-digit numeric code, 5-minute TTL, max 5 guesses per challenge). TOTP is not enabled. |
| **Step-up entry** | Only entered after `/sign-in` | `/_selfauth/api/validate` can redirect an already-logged-in SSO user **directly** to `/_selfauth/pow` or `/_selfauth/otp` with an `HttpOnly` `selfauth_flow` cookie set (no `sessionStorage` state). Therefore `/pow` and `/otp` **must work on cold load** and **`flow` in the JSON body is optional** when the cookie is present. |
| **Return URL (`rd`)** | Unspecified | Caddy redirects browsers to `/_selfauth/?rd=<encoded-path>`. Keep `?rd=...` intact on the URL when calling `POST /_selfauth/api/sign-in` — the server extracts `rd` from `Referer` (or `?rd=` on the POST URL itself). |
| **Error/Block query params** | Unspecified | Direct redirects from `/_selfauth/api/validate` pass `/_selfauth/blocked?ref=<reference>` and `/_selfauth/error?reason=forbidden`. |

---

## 2. Architecture & Caddy Integration

Caddy handles TLS, upstream proxying, and routing on every protected subdomain (`*.jelius.dev`):

```caddyfile
(selfauth) {
    handle /_selfauth/* {
        reverse_proxy 127.0.0.1:8080
    }
    handle /_selfauth {
        reverse_proxy 127.0.0.1:8080
    }
}

zaimu.jelius.dev {
    import selfauth

    handle {
        forward_auth 127.0.0.1:8080 {
            uri /_selfauth/api/validate
            header_up X-SelfAuth-Original-URI {uri}
            header_up X-Forwarded-Host {host}
        }
        reverse_proxy 127.0.0.1:5000
    }
}

```

Because `/_selfauth/*` is served on the **same origin** as each protected host (`zaimu.jelius.dev`, `tv.jelius.dev`, `git.jelius.dev`):

* `Host` / `X-Forwarded-Host` identifies the target service automatically.
* All frontend `fetch()` calls must use same-origin relative URLs (`/_selfauth/api/...`) with `credentials: "include"`.
* Browsers automatically send `Origin` and `Referer` (`Referrer-Policy: same-origin` is set on all HTML responses).

---

## 3. Security Headers, CSP & Cookies

### HTML & Static Asset Headers

* **SPA HTML (`/_selfauth`, `/_selfauth/`, `/_selfauth/pow`, `/_selfauth/otp`, `/_selfauth/error`, `/_selfauth/blocked`):**
* `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; worker-src blob:; frame-ancestors 'none'; base-uri 'self'`
* `X-Content-Type-Options: nosniff`
* `Referrer-Policy: same-origin`
* `Cache-Control: no-store`


* **Static assets (`/_selfauth/static/*`):**
* `X-Content-Type-Options: nosniff`
* `Cache-Control: public, max-age=3600`


* **All API responses (`/_selfauth/api/*`):**
* `Cache-Control: no-store`
* `Content-Type: application/json; charset=utf-8`



### Cookies

| Cookie | Scope & Flags | Lifetime | Notes |
| --- | --- | --- | --- |
| `selfauth_flow` | **Host-only**, `Path=/`, `HttpOnly`, `Secure`, `SameSite=Lax` | 10 min (`Max-Age=600`) | Identifies an active sign-in or step-up flow. Because it is `HttpOnly`, JS cannot read it via `document.cookie`. The server echoes `"flow": "<token>"` in `accept` responses (`next:"pow"`, `next:"otp"`). |
| `selfauth_auth` | `Domain=.jelius.dev` *(omitted on localhost)*, `Path=/`, `HttpOnly`, `Secure`, `SameSite=Lax` | 7 days (`Max-Age=604800`) | Cross-subdomain SSO session cookie. Cleared on logout or invalid/revoked session detection. |

### Flow Token Handling Rule (`POST /_selfauth/api/pow` & `POST /_selfauth/api/otp`)

The server accepts the flow token from:

1. The `selfauth_flow` cookie alone (e.g., after a direct step-up `302` redirect to `/_selfauth/pow` or `/_selfauth/otp`),
2. The JSON `"flow"` field alone, or
3. Both — **in which case they MUST match exactly** (constant-time comparison; mismatch returns `400`).

> **Frontend requirement:** Do **not** block form submission on `/_selfauth/pow` or `/_selfauth/otp` if no `flow` token is found in JS memory/`sessionStorage` — omit `"flow"` (or send `""`) and rely on `credentials: "include"` so the `HttpOnly` `selfauth_flow` cookie authenticates the step-up flow.

---

## 4. Universal `AuthResponse` Union

All `POST` endpoints return UTF-8 JSON matching this union (even on `4xx`/`5xx`):

```ts
type AuthResponse =
  | { status: "accept"; next: "pow"; pow: PowChallenge; flow: string }
  | { status: "accept"; next: "otp"; otp: { hint: string }; flow: string }
  | { status: "accept"; next: "done"; redirect: string }
  | { status: "reject"; reason: "generic"; message?: string }
  | { status: "reject"; reason: "blocked"; reference: string };

type PowChallenge = {
  algorithm: "sha256";
  challenge: string;   // 48-char hex string
  difficulty: number;  // integer 0..40 (leading zero bits)
};

```

### CSRF & Request Requirements on All `POST` Endpoints

1. `Origin` header **must** match `https://<host>` or `http://<host>` (where `<host>` is `X-Forwarded-Host` or `Host`). Missing or mismatched `Origin` returns `403` `reject/generic` (`"invalid origin"`).
2. `Content-Type` **must** start with `application/json` (required on `/sign-in`, `/pow`, `/otp`; optional on `/logout` when body is empty). Otherwise returns `415` `reject/generic`.

---

## 5. Endpoint Reference

### 5.1 `GET /_selfauth/api/validate` *(Caddy `forward_auth` internal endpoint)*

Not called directly by the frontend, but drives the browser redirects the frontend lands on:

* **Authenticated & authorized (including satisfied step-ups):** `200 OK` with `X-SelfAuth-User`, `X-SelfAuth-Email`, `X-SelfAuth-Role`.
* **Unauthenticated browser navigation** (`Accept: text/html` or `Sec-Fetch-Mode: navigate`, non-`/api/` path): `302 Found` → `Location: /_selfauth/?rd=<percent-encoded-original-uri>`.
* **Unauthenticated XHR / `fetch()` / `/api/*`:** `401 Unauthorized` JSON (`reject/generic`).
* **Authenticated SSO session needing step-up (browser):** Creates/reuses a step-up flow, sets `Set-Cookie: selfauth_flow=...`, and returns `302 Found` → `Location: /_selfauth/pow` or `/_selfauth/otp`.
* **Hard-blocked IP or user (browser):** `302 Found` → `Location: /_selfauth/blocked?ref=<reference>`.
* **Missing service access (browser):** `302 Found` → `Location: /_selfauth/error?reason=forbidden`.

### 5.2 `POST /_selfauth/api/sign-in`

Verifies credentials and starts a sign-in flow (or immediately completes if the service requires neither PoW nor OTP).

* **Request JSON:**
```json
{ "email": "personal@jelius.dev", "password": "••••••••" }

```


*(Strictly `"email"`, **not** `"username"`. Max lengths: email ≤ 254 chars, password ≤ 256 chars.)*
* **Return path (`rd`):** Extracted from `?rd=...` on the POST URL, or automatically from `?rd=...` inside the `Referer` header. Sanitized to a relative path starting with `/` (never `//`). Defaults to `/`.
* **Responses:**
* `200` `accept` / `next:"pow"` (+ `Set-Cookie: selfauth_flow=...`)
* `200` `accept` / `next:"otp"` (+ `Set-Cookie: selfauth_flow=...`, sends 6-digit email OTP)
* `200` `accept` / `next:"done"` (+ clears `selfauth_flow`, sets `selfauth_auth` on `.jelius.dev`)
* `401` `reject` / `reason:"generic"` (indistinguishable for unknown user, bad password, disabled user, or soft-locked account after 5 failed passwords)
* `403` `reject` / `reason:"blocked"` with `"reference"` (hard IP or user block)
* `429` `reject` / `reason:"generic"` (IP failure rate limit or OTP send rate limit)



### 5.3 `GET /_selfauth/api/pow`

Fetches the currently pending, unsolved PoW challenge for the `selfauth_flow` cookie. Used when `/_selfauth/pow` loads without `sessionStorage` state (page reload **or** direct step-up redirect from `/_selfauth/api/validate`).

* **200 OK:** `{"pow": {"algorithm": "sha256", "challenge": "...", "difficulty": 12}}`
* **404 Not Found:** `{"status": "reject", "reason": "generic", "message": "no pending challenge"}`
* **403 Forbidden:** `{"status": "reject", "reason": "blocked", "reference": "..."}`

### 5.4 `POST /_selfauth/api/pow`

Verifies a solved PoW challenge and advances the flow.

* **Request JSON:**
```json
{ "flow": "<optional if selfauth_flow cookie is sent>", "challenge": "<challenge>", "nonce": "5768" }

```


* `nonce` must be a **string** of ASCII decimal digits (no whitespace, no leading signs).
* Hash rule: `SHA-256("<challenge>:<nonce>")` must have at least `difficulty` leading zero **bits**.


* **Responses:**
* `200` `accept` / `next:"otp"` (if service also requires OTP; issues 6-digit email OTP and echoes `"flow"`)
* `200` `accept` / `next:"done"` (clears `selfauth_flow`; sets `selfauth_auth` for fresh logins, or records `session_stepups` for step-up flows)
* `400` / `401` / `429` `reject` / `reason:"generic"` (wrong nonce, mismatch, expired, replayed, or > 10 failed attempts)
* `403` `reject` / `reason:"blocked"`



### 5.5 `POST /_selfauth/api/otp`

Verifies the 6-digit email OTP and completes the flow.

* **Request JSON:**
```json
{ "code": "123456", "flow": "<optional if selfauth_flow cookie is sent>" }

```


* Server strips ASCII whitespace from `code` and requires 1–12 ASCII digits.
* Enforces PoW completion first if `pow_required = 1` (cannot skip `/pow`).
* Max **5** failed guesses per challenge; on the 5th failure, the challenge is burned, the flow is marked `failed`, and `selfauth_flow` is cleared.


* **Responses:**
* `200` `accept` / `next:"done"` with `"redirect": "https://<service.host><return_url>"` (clears `selfauth_flow`; sets `selfauth_auth` for fresh logins, or records `session_stepups` for step-ups)
* `400` / `401` / `429` `reject` / `reason:"generic"`
* `403` `reject` / `reason:"blocked"`



### 5.6 `POST /_selfauth/api/logout`

Revokes the active SSO session, clears `session_stepups`, fails pending flows, and clears both cookies.

* **Request:** Empty body, or JSON `{"scope": "current"}` / `{"scope": "all"}` (with `Content-Type: application/json`).
* **Response (`200 OK`, idempotent):**
* Clears `selfauth_flow` and `selfauth_auth`
* Body: `{"status":"accept","next":"done","redirect":"/_selfauth/"}`



---

## 6. Live Captured `curl` Transcripts

Captured directly against `http://localhost:8080` using the seeded development hosts:

* `zaimu.jelius.dev`: `require_pow=1 (difficulty=12)`, `require_otp=1`
* `tv.jelius.dev`: `require_pow=0`, `require_otp=0`
* `git.jelius.dev`: `require_pow=0`, `require_otp=1`
* `198.51.100.10`: hard-blocked IP (`BLK-DEV-001`)

### 6.1 Unauthenticated Browser Request (`GET /_selfauth/api/validate`)

Browser navigations (`Accept: text/html` or `Sec-Fetch-Mode: navigate`) receive a `302` redirect to `/_selfauth/?rd=...`.

**Request:**

```bash
curl -i -X GET http://localhost:8080/_selfauth/api/validate \
  -H 'X-Forwarded-Host: zaimu.jelius.dev' \
  -H 'X-SelfAuth-Original-URI: /dashboard' \
  -H 'Accept: text/html'

```

**Response:**

```http
HTTP/1.1 302 Found
content-length:0
location:/_selfauth/?rd=%2Fdashboard
date:Wed, 09 Dec 2026 16:15:56 GMT
cache-control:no-store
content-type:text/plain; charset=utf-8

```

### 6.2 Unauthenticated API / XHR Request (`GET /_selfauth/api/validate`)

API/XHR calls receive `401` JSON rather than an HTML redirect.

**Request:**

```bash
curl -i -X GET http://localhost:8080/_selfauth/api/validate \
  -H 'X-Forwarded-Host: zaimu.jelius.dev' \
  -H 'X-SelfAuth-Original-URI: /api/dashboard' \
  -H 'Accept: application/json'

```

**Response:**

```http
HTTP/1.1 401 Unauthorized
cache-control:no-store
content-length:74
date:Wed, 09 Dec 2026 16:15:56 GMT
content-type:application/json; charset=utf-8

{"status":"reject","reason":"generic","message":"authentication required"}

```

### 6.3 Invalid Credentials (`POST /_selfauth/api/sign-in`)

Unknown email, wrong password, disabled user, and soft-locked accounts all return the same `401` `reject/generic` body.

**Request:**

```bash
curl -i -X POST http://localhost:8080/_selfauth/api/sign-in \
  -H 'Host: zaimu.jelius.dev' \
  -H 'Origin: https://zaimu.jelius.dev' \
  -H 'Content-Type: application/json' \
  -d '{"email":"personal@jelius.dev","password":"wrong-password-test"}'

```

**Response:**

```http
HTTP/1.1 401 Unauthorized
cache-control:no-store
content-length:38
date:Wed, 09 Dec 2026 16:15:56 GMT
content-type:application/json; charset=utf-8

{"status":"reject","reason":"generic"}

```

### 6.4 CSRF Origin Mismatch (`POST /_selfauth/api/sign-in`)

POST endpoints reject missing or mismatched `Origin` headers with `403`.

**Request:**

```bash
curl -i -X POST http://localhost:8080/_selfauth/api/sign-in \
  -H 'Host: zaimu.jelius.dev' \
  -H 'Origin: https://evil.example' \
  -H 'Content-Type: application/json' \
  -d '{"email":"personal@jelius.dev","password":"password"}'

```

**Response:**

```http
HTTP/1.1 403 Forbidden
cache-control:no-store
content-length:65
date:Wed, 09 Dec 2026 16:15:56 GMT
content-type:application/json; charset=utf-8

{"status":"reject","reason":"generic","message":"invalid origin"}

```

### 6.5 Hard-Blocked IP (`POST /_selfauth/api/sign-in`)

Active rows in `blocks` return `403` with `reason:"blocked"` and an audit `reference`.

**Request:**

```bash
curl -i -X POST http://localhost:8080/_selfauth/api/sign-in \
  -H 'Host: zaimu.jelius.dev' \
  -H 'Origin: https://zaimu.jelius.dev' \
  -H 'X-Forwarded-For: 198.51.100.10' \
  -H 'Content-Type: application/json' \
  -d '{"email":"personal@jelius.dev","password":"password"}'

```

**Response:**

```http
HTTP/1.1 403 Forbidden
cache-control:no-store
content-length:64
date:Wed, 09 Dec 2026 16:15:56 GMT
content-type:application/json; charset=utf-8

{"status":"reject","reason":"blocked","reference":"BLK-DEV-001"}

```

### 6.6 MFA Step 1 — Sign-In (`POST /_selfauth/api/sign-in`)

Uses the `email` key and passes `rd` via `Referer` (matching real browser behaviour). Server sets `HttpOnly` `selfauth_flow`, echoes `flow`, and returns `next:"pow"`.

**Request:**

```bash
curl -i -X POST http://localhost:8080/_selfauth/api/sign-in \
  -H 'Host: zaimu.jelius.dev' \
  -H 'Origin: https://zaimu.jelius.dev' \
  -H 'Referer: https://zaimu.jelius.dev/_selfauth/?rd=%2Fdashboard' \
  -H 'Content-Type: application/json' \
  -d '{"email":"personal@jelius.dev","password":"password"}'

```

**Response:**

```http
HTTP/1.1 200 OK
content-length:214
date:Wed, 09 Dec 2026 16:15:56 GMT
cache-control:no-store
set-cookie:selfauth_flow=b6007062bc4dbcf7c85e6c981fc4911236ca454e2be87134e500a0c378bb367e; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax
content-type:application/json; charset=utf-8

{"status":"accept","next":"pow","pow":{"algorithm":"sha256","challenge":"9bd187edfa9a340c3c071dee1bdca9c9699ae290eeababc4","difficulty":12},"flow":"b6007062bc4dbcf7c85e6c981fc4911236ca454e2be87134e500a0c378bb367e"}

```

### 6.7 MFA Step 2 — Re-fetch Pending PoW (`GET /_selfauth/api/pow`)

Returns the exact same unsolved challenge without minting a new one.

**Request:**

```bash
curl -i -X GET http://localhost:8080/_selfauth/api/pow \
  -H 'Host: zaimu.jelius.dev' \
  -H 'Cookie: selfauth_flow=b6007062bc4dbcf7c85e6c981fc4911236ca454e2be87134e500a0c378bb367e'

```

**Response:**

```http
HTTP/1.1 200 OK
cache-control:no-store
content-length:109
date:Wed, 09 Dec 2026 16:15:56 GMT
content-type:application/json; charset=utf-8

{"pow":{"algorithm":"sha256","challenge":"9bd187edfa9a340c3c071dee1bdca9c9699ae290eeababc4","difficulty":12}}

```

### 6.8 MFA Step 3 — Submit PoW Solution (`POST /_selfauth/api/pow`)

Solved locally with `nonce="2966"`. Transitions flow to `next:"otp"` and triggers the 6-digit email OTP.

**Request:**

```bash
curl -i -X POST http://localhost:8080/_selfauth/api/pow \
  -H 'Host: zaimu.jelius.dev' \
  -H 'Origin: https://zaimu.jelius.dev' \
  -H 'Content-Type: application/json' \
  -H 'Cookie: selfauth_flow=b6007062bc4dbcf7c85e6c981fc4911236ca454e2be87134e500a0c378bb367e' \
  -d '{"flow":"b6007062bc4dbcf7c85e6c981fc4911236ca454e2be87134e500a0c378bb367e","challenge":"9bd187edfa9a340c3c071dee1bdca9c9699ae290eeababc4","nonce":"2966"}'

```

**Response:**

```http
HTTP/1.1 200 OK
cache-control:no-store
content-length:158
date:Wed, 09 Dec 2026 16:15:56 GMT
content-type:application/json; charset=utf-8

{"status":"accept","next":"otp","otp":{"hint":"Check registered email for the OTP"},"flow":"b6007062bc4dbcf7c85e6c981fc4911236ca454e2be87134e500a0c378bb367e"}

```

### 6.9 MFA Step 4 — Submit Email OTP (`POST /_selfauth/api/otp`)

Completes the flow, clears `selfauth_flow`, sets SSO `selfauth_auth` on `Domain=.jelius.dev`, and returns `next:"done"` with the preserved `/dashboard` redirect.

**Request:**

```bash
curl -i -X POST http://localhost:8080/_selfauth/api/otp \
  -H 'Host: zaimu.jelius.dev' \
  -H 'Origin: https://zaimu.jelius.dev' \
  -H 'Content-Type: application/json' \
  -H 'Cookie: selfauth_flow=b6007062bc4dbcf7c85e6c981fc4911236ca454e2be87134e500a0c378bb367e' \
  -d '{"code":"106413","flow":"b6007062bc4dbcf7c85e6c981fc4911236ca454e2be87134e500a0c378bb367e"}'

```

**Response:**

```http
HTTP/1.1 200 OK
content-length:81
date:Wed, 09 Dec 2026 16:16:03 GMT
cache-control:no-store
set-cookie:selfauth_flow=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax
set-cookie:selfauth_auth=7bfbdfd3d82e9e53dad8057c98512b3fb8a2eb835cd00c1bece940107cdce28d; Domain=.jelius.dev; Path=/; Max-Age=604800; HttpOnly; Secure; SameSite=Lax
content-type:application/json; charset=utf-8

{"status":"accept","next":"done","redirect":"https://zaimu.jelius.dev/dashboard"}

```

### 6.10 Authenticated Validation on `zaimu.jelius.dev` (`GET /_selfauth/api/validate`)

Session and both `pow` + `otp` step-ups are satisfied; returns `200 OK` with `X-SelfAuth-*` identity headers.

**Request:**

```bash
curl -i -X GET http://localhost:8080/_selfauth/api/validate \
  -H 'X-Forwarded-Host: zaimu.jelius.dev' \
  -H 'X-SelfAuth-Original-URI: /dashboard' \
  -H 'Accept: text/html' \
  -H 'Cookie: selfauth_auth=7bfbdfd3d82e9e53dad8057c98512b3fb8a2eb835cd00c1bece940107cdce28d'

```

**Response:**

```http
HTTP/1.1 200 OK
content-length:0
x-selfauth-email:personal@jelius.dev
x-selfauth-user:kazuma
cache-control:no-store
date:Wed, 09 Dec 2026 16:16:03 GMT
x-selfauth-role:admin
content-type:text/plain; charset=utf-8

```

### 6.11 Cross-Subdomain SSO on `tv.jelius.dev` (`GET /_selfauth/api/validate`)

Same `selfauth_auth` cookie immediately authorizes `tv.jelius.dev` (`require_pow=0`, `require_otp=0`).

**Request:**

```bash
curl -i -X GET http://localhost:8080/_selfauth/api/validate \
  -H 'X-Forwarded-Host: tv.jelius.dev' \
  -H 'X-SelfAuth-Original-URI: /' \
  -H 'Accept: text/html' \
  -H 'Cookie: selfauth_auth=7bfbdfd3d82e9e53dad8057c98512b3fb8a2eb835cd00c1bece940107cdce28d'

```

**Response:**

```http
HTTP/1.1 200 OK
content-length:0
x-selfauth-email:personal@jelius.dev
x-selfauth-user:kazuma
cache-control:no-store
date:Wed, 09 Dec 2026 16:16:03 GMT
x-selfauth-role:admin
content-type:text/plain; charset=utf-8

```

### 6.12 Cross-Subdomain Step-Up Trigger on `git.jelius.dev` (`GET /_selfauth/api/validate`)

Valid SSO session visiting a host that requires OTP gets a `selfauth_flow` cookie and a direct `302` to `/_selfauth/otp` (no `/sign-in` step).

**Request:**

```bash
curl -i -X GET http://localhost:8080/_selfauth/api/validate \
  -H 'X-Forwarded-Host: git.jelius.dev' \
  -H 'X-SelfAuth-Original-URI: /jelius-sama' \
  -H 'Accept: text/html' \
  -H 'Cookie: selfauth_auth=7bfbdfd3d82e9e53dad8057c98512b3fb8a2eb835cd00c1bece940107cdce28d'

```

**Response:**

```http
HTTP/1.1 302 Found
content-length:0
location:/_selfauth/otp
date:Wed, 09 Dec 2026 16:16:03 GMT
cache-control:no-store
set-cookie:selfauth_flow=cb040a3e40a9f9e3145bb428ebc832f8e334689e4300ad5e30bf35977e6572c3; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax
content-type:text/plain; charset=utf-8

```

### 6.13 Logout (`POST /_selfauth/api/logout`)

Revokes the active session, deletes its `session_stepups`, fails pending step-up flows, and clears both cookies.

**Request:**

```bash
curl -i -X POST http://localhost:8080/_selfauth/api/logout \
  -H 'Host: zaimu.jelius.dev' \
  -H 'Origin: https://zaimu.jelius.dev' \
  -H 'Cookie: selfauth_auth=7bfbdfd3d82e9e53dad8057c98512b3fb8a2eb835cd00c1bece940107cdce28d'

```

**Response:**

```http
HTTP/1.1 200 OK
content-length:58
date:Wed, 09 Dec 2026 16:16:03 GMT
cache-control:no-store
set-cookie:selfauth_flow=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax
set-cookie:selfauth_auth=; Domain=.jelius.dev; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax
content-type:application/json; charset=utf-8

{"status":"accept","next":"done","redirect":"/_selfauth/"}

```

### 6.14 Post-Logout Validation (`GET /_selfauth/api/validate`)

Revoked cookie is rejected, cleared via `Set-Cookie`, and redirected back to `/_selfauth/?rd=%2Fdashboard`.

**Request:**

```bash
curl -i -X GET http://localhost:8080/_selfauth/api/validate \
  -H 'X-Forwarded-Host: zaimu.jelius.dev' \
  -H 'X-SelfAuth-Original-URI: /dashboard' \
  -H 'Accept: text/html' \
  -H 'Cookie: selfauth_auth=7bfbdfd3d82e9e53dad8057c98512b3fb8a2eb835cd00c1bece940107cdce28d'

```

**Response:**

```http
HTTP/1.1 302 Found
content-length:0
location:/_selfauth/?rd=%2Fdashboard
date:Wed, 09 Dec 2026 16:16:03 GMT
cache-control:no-store
set-cookie:selfauth_auth=; Domain=.jelius.dev; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax
content-type:text/plain; charset=utf-8

```
