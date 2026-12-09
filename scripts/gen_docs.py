#!/usr/bin/env python3
"""
Captures live curl transcripts from a running SelfAuth v2 server and generates
the authoritative server-side API contract Markdown document for frontend hand-off.

Usage:
    python3 capture_selfauth_contract.py
    python3 capture_selfauth_contract.py --base http://localhost:8080 --out SELFAUTH_SERVER_CONTRACT.md
"""

import argparse
import datetime
import hashlib
import json
import re
import shlex
import subprocess
import sys
from typing import Dict, List, Optional, Tuple


def run_curl(
    method: str,
    url: str,
    headers: Optional[List[str]] = None,
    json_body: Optional[dict] = None,
) -> Tuple[str, str, str, str]:
    """
    Runs curl -sS -i and returns:
      (formatted_cmd, raw_response, raw_headers, raw_body)
    """
    cmd = ["curl", "-sS", "-i", "-X", method, url]
    for h in headers or []:
        cmd.extend(["-H", h])
    if json_body is not None:
        cmd.extend(["-d", json.dumps(json_body, separators=(",", ":"))])

    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(
            f"curl failed (exit {proc.returncode}) for {method} {url}:\n{proc.stderr}"
        )

    raw = proc.stdout
    if "\r\n\r\n" in raw:
        raw_headers, raw_body = raw.split("\r\n\r\n", 1)
    elif "\n\n" in raw:
        raw_headers, raw_body = raw.split("\n\n", 1)
    else:
        raw_headers, raw_body = raw, ""

    # Pretty multi-line command for Markdown docs
    parts = [f"curl -i -X {shlex.quote(method)} {shlex.quote(url)}"]
    for h in headers or []:
        parts.append(f"  -H {shlex.quote(h)}")
    if json_body is not None:
        parts.append(
            f"  -d {shlex.quote(json.dumps(json_body, separators=(',', ':')))}"
        )
    formatted_cmd = " \\\n".join(parts)

    return formatted_cmd, raw.replace("\r\n", "\n").rstrip("\n"), raw_headers, raw_body


def extract_cookies(raw_headers: str) -> Dict[str, str]:
    cookies: Dict[str, str] = {}
    for name, value in re.findall(
        r"(?im)^set-cookie:\s*([^=;\s]+)=([^;\r\n]*)", raw_headers
    ):
        cookies[name.strip()] = value.strip()
    return cookies


def parse_json_body(raw_body: str, context: str) -> dict:
    try:
        return json.loads(raw_body)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"Expected JSON response in {context}, got:\n{raw_body}"
        ) from exc


def solve_pow(challenge: str, difficulty: int) -> str:
    if difficulty < 0 or difficulty > 40:
        raise ValueError(f"Unsupported PoW difficulty: {difficulty}")
    nonce = 0
    shift = 256 - difficulty
    while True:
        digest = hashlib.sha256(f"{challenge}:{nonce}".encode("utf-8")).digest()
        if difficulty == 0 or (int.from_bytes(digest, "big") >> shift) == 0:
            return str(nonce)
        nonce += 1


def build_contract_markdown(
    base_url: str,
    transcripts: List[Tuple[str, str, str, str]],
) -> str:
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )

    sections: List[str] = []

    sections.append(
        f"""# SelfAuth v2 — Authoritative Server-Side Contract & Wire Transcripts

Generated: `{now_utc}` from live server at `{base_url}`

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
| **Sign-in payload key** | `{{"username": "...", "password": "..."}}` | **MUST send `"email"`**: `{{"email": "...", "password": "..."}}`. Sending `"username"` returns HTTP `400`. *(Server matches either `users.email` or `users.username` against the `"email"` value, but the JSON key is strictly `"email"`.)* |
| **SPA route prefix** | `/`, `/pow`, `/otp`, `/error`, `/blocked` | Mounted strictly under **`/_selfauth/*`**: `/_selfauth/`, `/_selfauth/pow`, `/_selfauth/otp`, `/_selfauth/error`, `/_selfauth/blocked` (plus `/_selfauth`). |
| **Static asset prefix** | `./styles.css`, `./main.js`, `./chunks/*` | Mounted automatically at **`/_selfauth/static/*`** (e.g. `/_selfauth/static/main.js`, `/_selfauth/static/styles.css`, `/_selfauth/static/chunks/...`). Point `index.html` and esbuild `--public-path` to `/_selfauth/static/`. |
| **Validation endpoint** | Implicit gateway interception | `GET /_selfauth/api/validate` (called by Caddy `forward_auth`, not by the SPA). |
| **Logout endpoint** | Not specified | `POST /_selfauth/api/logout` (supports empty body or `{{"scope": "current" \\| "all"}}`). |
| **OTP mechanism** | TOTP (authenticator app) | **Email OTP** (6-digit numeric code, 5-minute TTL, max 5 guesses per challenge). TOTP is not enabled. |
| **Step-up entry** | Only entered after `/sign-in` | `/_selfauth/api/validate` can redirect an already-logged-in SSO user **directly** to `/_selfauth/pow` or `/_selfauth/otp` with an `HttpOnly` `selfauth_flow` cookie set (no `sessionStorage` state). Therefore `/pow` and `/otp` **must work on cold load** and **`flow` in the JSON body is optional** when the cookie is present. |
| **Return URL (`rd`)** | Unspecified | Caddy redirects browsers to `/_selfauth/?rd=<encoded-path>`. Keep `?rd=...` intact on the URL when calling `POST /_selfauth/api/sign-in` — the server extracts `rd` from `Referer` (or `?rd=` on the POST URL itself). |
| **Error/Block query params** | Unspecified | Direct redirects from `/_selfauth/api/validate` pass `/_selfauth/blocked?ref=<reference>` and `/_selfauth/error?reason=forbidden`. |

---

## 2. Architecture & Caddy Integration

Caddy handles TLS, upstream proxying, and routing on every protected subdomain (`*.jelius.dev`):

```caddyfile
(selfauth) {{
    handle /_selfauth/* {{
        reverse_proxy 127.0.0.1:8080
    }}
    handle /_selfauth {{
        reverse_proxy 127.0.0.1:8080
    }}
}}

zaimu.jelius.dev {{
    import selfauth

    handle {{
        forward_auth 127.0.0.1:8080 {{
            uri /_selfauth/api/validate
            header_up X-SelfAuth-Original-URI {{uri}}
            header_up X-Forwarded-Host {{host}}
        }}
        reverse_proxy 127.0.0.1:5000
    }}
}}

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
  | {{ status: "accept"; next: "pow"; pow: PowChallenge; flow: string }}
  | {{ status: "accept"; next: "otp"; otp: {{ hint: string }}; flow: string }}
  | {{ status: "accept"; next: "done"; redirect: string }}
  | {{ status: "reject"; reason: "generic"; message?: string }}
  | {{ status: "reject"; reason: "blocked"; reference: string }};

type PowChallenge = {{
  algorithm: "sha256";
  challenge: string;   // 48-char hex string
  difficulty: number;  // integer 0..40 (leading zero bits)
}};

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
{{ "email": "personal@jelius.dev", "password": "••••••••" }}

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

* **200 OK:** `{{"pow": {{"algorithm": "sha256", "challenge": "...", "difficulty": 12}}}}`
* **404 Not Found:** `{{"status": "reject", "reason": "generic", "message": "no pending challenge"}}`
* **403 Forbidden:** `{{"status": "reject", "reason": "blocked", "reference": "..."}}`

### 5.4 `POST /_selfauth/api/pow`

Verifies a solved PoW challenge and advances the flow.

* **Request JSON:**
```json
{{ "flow": "<optional if selfauth_flow cookie is sent>", "challenge": "<challenge>", "nonce": "5768" }}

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
{{ "code": "123456", "flow": "<optional if selfauth_flow cookie is sent>" }}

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

* **Request:** Empty body, or JSON `{{"scope": "current"}}` / `{{"scope": "all"}}` (with `Content-Type: application/json`).
* **Response (`200 OK`, idempotent):**
* Clears `selfauth_flow` and `selfauth_auth`
* Body: `{{"status":"accept","next":"done","redirect":"/_selfauth/"}}`



---

## 6. Live Captured `curl` Transcripts

Captured directly against `{base_url}` using the seeded development hosts:

* `zaimu.jelius.dev`: `require_pow=1 (difficulty=12)`, `require_otp=1`
* `tv.jelius.dev`: `require_pow=0`, `require_otp=0`
* `git.jelius.dev`: `require_pow=0`, `require_otp=1`
* `198.51.100.10`: hard-blocked IP (`BLK-DEV-001`)
"""
    )
    for idx, (title, note, cmd, raw_resp) in enumerate(transcripts, start=1):
        note_block = f"{note}\n\n" if note else ""
        sections.append(
            f"""### 6.{idx} {title}

{note_block}**Request:**

```bash
{cmd}

```

**Response:**

```http
{raw_resp}

```
"""
    )
    return "\n".join(sections)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run live SelfAuth curl flow and generate frontend hand-off contract."
    )
    parser.add_argument(
        "--base",
        default="http://localhost:8080",
        help="SelfAuth dev server base URL (default: http://localhost:8080)",
    )
    parser.add_argument(
        "--email",
        default="personal@jelius.dev",
        help="Test user email (default: personal@jelius.dev)",
    )
    parser.add_argument(
        "--password",
        default="password",
        help="Test user password (default: password)",
    )
    parser.add_argument(
        "--out",
        default="SELFAUTH_SERVER_CONTRACT.md",
        help="Output Markdown path (default: SELFAUTH_SERVER_CONTRACT.md)",
    )
    args = parser.parse_args()
    base = args.base.rstrip("/")

    transcripts: List[Tuple[str, str, str, str]] = []

    def record(title: str, note: str, cmd: str, raw_resp: str) -> None:
        transcripts.append((title, note, cmd, raw_resp))
        first_line = raw_resp.splitlines()[0] if raw_resp else "<empty>"
        print(f"  -> {title}: {first_line}")

    print(f"[*] Capturing live SelfAuth flows against {base} ...")

    # 1. Unauthenticated browser validate -> 302 to /_selfauth/?rd=%2Fdashboard
    cmd, raw, _, _ = run_curl(
        "GET",
        f"{base}/_selfauth/api/validate",
        headers=[
            "X-Forwarded-Host: zaimu.jelius.dev",
            "X-SelfAuth-Original-URI: /dashboard",
            "Accept: text/html",
        ],
    )
    record(
        "Unauthenticated Browser Request (`GET /_selfauth/api/validate`)",
        "Browser navigations (`Accept: text/html` or `Sec-Fetch-Mode: navigate`) receive a `302` redirect to `/_selfauth/?rd=...`.",
        cmd,
        raw,
    )

    # 2. Unauthenticated API/XHR validate -> 401 JSON
    cmd, raw, _, _ = run_curl(
        "GET",
        f"{base}/_selfauth/api/validate",
        headers=[
            "X-Forwarded-Host: zaimu.jelius.dev",
            "X-SelfAuth-Original-URI: /api/dashboard",
            "Accept: application/json",
        ],
    )
    record(
        "Unauthenticated API / XHR Request (`GET /_selfauth/api/validate`)",
        "API/XHR calls receive `401` JSON rather than an HTML redirect.",
        cmd,
        raw,
    )

    # 3. Wrong password -> 401 generic reject (single attempt; reset upon next success)
    cmd, raw, _, _ = run_curl(
        "POST",
        f"{base}/_selfauth/api/sign-in",
        headers=[
            "Host: zaimu.jelius.dev",
            "Origin: https://zaimu.jelius.dev",
            "Content-Type: application/json",
        ],
        json_body={"email": args.email, "password": "wrong-password-test"},
    )
    record(
        "Invalid Credentials (`POST /_selfauth/api/sign-in`)",
        "Unknown email, wrong password, disabled user, and soft-locked accounts all return the same `401` `reject/generic` body.",
        cmd,
        raw,
    )

    # 4. Bad Origin -> 403 CSRF reject
    cmd, raw, _, _ = run_curl(
        "POST",
        f"{base}/_selfauth/api/sign-in",
        headers=[
            "Host: zaimu.jelius.dev",
            "Origin: https://evil.example",
            "Content-Type: application/json",
        ],
        json_body={"email": args.email, "password": args.password},
    )
    record(
        "CSRF Origin Mismatch (`POST /_selfauth/api/sign-in`)",
        "POST endpoints reject missing or mismatched `Origin` headers with `403`.",
        cmd,
        raw,
    )

    # 5. Hard-blocked IP -> 403 blocked reject with reference
    cmd, raw, _, _ = run_curl(
        "POST",
        f"{base}/_selfauth/api/sign-in",
            headers=[
            "Host: zaimu.jelius.dev",
            "Origin: https://zaimu.jelius.dev",
            "X-Forwarded-For: 198.51.100.10",
            "Content-Type: application/json",
        ],
        json_body={"email": args.email, "password": args.password},
    )
    record(
        "Hard-Blocked IP (`POST /_selfauth/api/sign-in`)",
        "Active rows in `blocks` return `403` with `reason:\"blocked\"` and an audit `reference`.",
        cmd,
        raw,
    )

    # 6. Full MFA flow on zaimu.jelius.dev: Step 1 — Sign-in (with Referer carrying ?rd=)
    cmd, raw, raw_hdrs, raw_body = run_curl(
        "POST",
        f"{base}/_selfauth/api/sign-in",
        headers=[
            "Host: zaimu.jelius.dev",
            "Origin: https://zaimu.jelius.dev",
            "Referer: https://zaimu.jelius.dev/_selfauth/?rd=%2Fdashboard",
            "Content-Type: application/json",
        ],
        json_body={"email": args.email, "password": args.password},
    )
    record(
        "MFA Step 1 — Sign-In (`POST /_selfauth/api/sign-in`)",
        "Uses the `email` key and passes `rd` via `Referer` (matching real browser behaviour). Server sets `HttpOnly` `selfauth_flow`, echoes `flow`, and returns `next:\"pow\"`.",
        cmd,
        raw,
    )

    sign_in_json = parse_json_body(raw_body, "POST /_selfauth/api/sign-in")
    if sign_in_json.get("status") != "accept" or sign_in_json.get("next") != "pow":
        raise RuntimeError(
            f"Expected accept/pow from zaimu.jelius.dev sign-in, got:\n{raw}"
        )

    cookies = extract_cookies(raw_hdrs)
    flow_token = cookies.get("selfauth_flow") or sign_in_json.get("flow")
    pow_obj = sign_in_json["pow"]
    challenge = pow_obj["challenge"]
    difficulty = int(pow_obj["difficulty"])
    if not flow_token:
        raise RuntimeError("No selfauth_flow token returned from sign-in")

    # 7. MFA Step 2 — GET /_selfauth/api/pow (page reload / cold-load recovery)
    cmd, raw, _, raw_body = run_curl(
        "GET",
        f"{base}/_selfauth/api/pow",
        headers=[
            "Host: zaimu.jelius.dev",
            f"Cookie: selfauth_flow={flow_token}",
        ],
    )
    record(
        "MFA Step 2 — Re-fetch Pending PoW (`GET /_selfauth/api/pow`)",
        "Returns the exact same unsolved challenge without minting a new one.",
        cmd,
        raw,
    )
    get_pow_json = parse_json_body(raw_body, "GET /_selfauth/api/pow")
    if get_pow_json.get("pow", {}).get("challenge") != challenge:
        raise RuntimeError(f"GET /_selfauth/api/pow returned mismatched challenge:\n{raw}")

    # 8. Solve PoW locally and POST /_selfauth/api/pow
    print(f"[*] Solving PoW (difficulty={difficulty}, challenge={challenge}) ...")
    nonce = solve_pow(challenge, difficulty)
    print(f"  -> Found valid nonce: {nonce}")

    cmd, raw, _, raw_body = run_curl(
        "POST",
        f"{base}/_selfauth/api/pow",
        headers=[
            "Host: zaimu.jelius.dev",
            "Origin: https://zaimu.jelius.dev",
            "Content-Type: application/json",
            f"Cookie: selfauth_flow={flow_token}",
        ],
        json_body={"flow": flow_token, "challenge": challenge, "nonce": nonce},
    )
    record(
        "MFA Step 3 — Submit PoW Solution (`POST /_selfauth/api/pow`)",
        f"Solved locally with `nonce=\"{nonce}\"`. Transitions flow to `next:\"otp\"` and triggers the 6-digit email OTP.",
        cmd,
        raw,
    )
    pow_post_json = parse_json_body(raw_body, "POST /_selfauth/api/pow")
    if pow_post_json.get("status") != "accept" or pow_post_json.get("next") != "otp":
        raise RuntimeError(f"Expected accept/otp from POST /_selfauth/api/pow, got:\n{raw}")

    # 9. Prompt user for OTP printed in SelfAuth console and submit POST /_selfauth/api/otp
    print("\n" + "=" * 64)
    print("Check your SelfAuth server console for `[SelfAuth OTP STUB]`")
    print("=" * 64)
    otp_code = ""
    while not otp_code:
        otp_code = input("Paste the 6-digit OTP code here: ").strip()

    cmd, raw, raw_hdrs, raw_body = run_curl(
        "POST",
        f"{base}/_selfauth/api/otp",
        headers=[
            "Host: zaimu.jelius.dev",
            "Origin: https://zaimu.jelius.dev",
            "Content-Type: application/json",
            f"Cookie: selfauth_flow={flow_token}",
        ],
        json_body={"code": otp_code, "flow": flow_token},
    )
    record(
        "MFA Step 4 — Submit Email OTP (`POST /_selfauth/api/otp`)",
        "Completes the flow, clears `selfauth_flow`, sets SSO `selfauth_auth` on `Domain=.jelius.dev`, and returns `next:\"done\"` with the preserved `/dashboard` redirect.",
        cmd,
        raw,
    )
    otp_json = parse_json_body(raw_body, "POST /_selfauth/api/otp")
    if otp_json.get("status") != "accept" or otp_json.get("next") != "done":
        raise RuntimeError(f"Expected accept/done from POST /_selfauth/api/otp, got:\n{raw}")

    otp_cookies = extract_cookies(raw_hdrs)
    auth_token = otp_cookies.get("selfauth_auth")
    if not auth_token:
        raise RuntimeError(f"No selfauth_auth cookie returned from POST /_selfauth/api/otp:\n{raw}")

    # 10. Validate authenticated session on zaimu.jelius.dev -> 200 OK
    cmd, raw, _, _ = run_curl(
        "GET",
        f"{base}/_selfauth/api/validate",
        headers=[
            "X-Forwarded-Host: zaimu.jelius.dev",
            "X-SelfAuth-Original-URI: /dashboard",
            "Accept: text/html",
            f"Cookie: selfauth_auth={auth_token}",
        ],
    )
    record(
        "Authenticated Validation on `zaimu.jelius.dev` (`GET /_selfauth/api/validate`)",
        "Session and both `pow` + `otp` step-ups are satisfied; returns `200 OK` with `X-SelfAuth-*` identity headers.",
        cmd,
        raw,
    )

    # 11. SSO across hosts without step-up: tv.jelius.dev -> 200 OK
    cmd, raw, _, _ = run_curl(
        "GET",
        f"{base}/_selfauth/api/validate",
        headers=[
            "X-Forwarded-Host: tv.jelius.dev",
            "X-SelfAuth-Original-URI: /",
            "Accept: text/html",
            f"Cookie: selfauth_auth={auth_token}",
        ],
    )
    record(
        "Cross-Subdomain SSO on `tv.jelius.dev` (`GET /_selfauth/api/validate`)",
        "Same `selfauth_auth` cookie immediately authorizes `tv.jelius.dev` (`require_pow=0`, `require_otp=0`).",
        cmd,
        raw,
    )

    # 12. Cross-Subdomain Step-Up on git.jelius.dev (require_otp=1) -> 302 to /_selfauth/otp + selfauth_flow
    cmd, raw, _, _ = run_curl(
        "GET",
        f"{base}/_selfauth/api/validate",
        headers=[
            "X-Forwarded-Host: git.jelius.dev",
            "X-SelfAuth-Original-URI: /jelius-sama",
            "Accept: text/html",
            f"Cookie: selfauth_auth={auth_token}",
        ],
    )
    record(
        "Cross-Subdomain Step-Up Trigger on `git.jelius.dev` (`GET /_selfauth/api/validate`)",
        "Valid SSO session visiting a host that requires OTP gets a `selfauth_flow` cookie and a direct `302` to `/_selfauth/otp` (no `/sign-in` step).",
        cmd,
        raw,
    )

    # 13. Logout -> 200 OK, clears cookies, revokes session & step-ups
    cmd, raw, _, _ = run_curl(
        "POST",
        f"{base}/_selfauth/api/logout",
        headers=[
            "Host: zaimu.jelius.dev",
            "Origin: https://zaimu.jelius.dev",
            f"Cookie: selfauth_auth={auth_token}",
        ],
    )
    record(
        "Logout (`POST /_selfauth/api/logout`)",
        "Revokes the active session, deletes its `session_stepups`, fails pending step-up flows, and clears both cookies.",
        cmd,
        raw,
    )

    # 14. Validate with revoked session -> 302 back to /_selfauth/?rd=... + clears stale cookie
    cmd, raw, _, _ = run_curl(
        "GET",
        f"{base}/_selfauth/api/validate",
        headers=[
            "X-Forwarded-Host: zaimu.jelius.dev",
            "X-SelfAuth-Original-URI: /dashboard",
            "Accept: text/html",
            f"Cookie: selfauth_auth={auth_token}",
        ],
    )
    record(
        "Post-Logout Validation (`GET /_selfauth/api/validate`)",
        "Revoked cookie is rejected, cleared via `Set-Cookie`, and redirected back to `/_selfauth/?rd=%2Fdashboard`.",
        cmd,
        raw,
    )

    markdown = build_contract_markdown(base, transcripts)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(markdown)

    print(f"\n[+] Wrote authoritative contract + {len(transcripts)} live transcripts to {args.out}")
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        sys.exit(130)
    except Exception as exc:
        print(f"\n[!] Error: {exc}", file=sys.stderr)
        sys.exit(1)
