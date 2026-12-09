/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

// Shared UI + client glue for the SelfAuth flow (SelfAuth v2 contract).
//
// Lives in pages/ on purpose: the Makefile only runs Babel over pages/*.tsx
// and main.tsx, so anything containing JSX has to sit there to be compiled.
// It is never routed to, it only gets imported by the pages.
import type { JSX } from "@solidjs/web";

/* ------------------------------------------------------------------
   API contract
   ------------------------------------------------------------------ */

// Everything (SPA routes, assets, API) is mounted under this prefix.
export const BASE = "/_selfauth";
export const API = `${BASE}/api`;

export const EP = {
    signIn: `${API}/sign-in`, // POST { email, password }   (?rd= carries the return path)
    pow: `${API}/pow`,        // GET -> { pow }, POST { challenge, nonce }
    otp: `${API}/otp`,        // POST { code }
    logout: `${API}/logout`,  // POST
} as const;

// The flow token lives in an HttpOnly cookie (selfauth_flow). JS never sees it;
// the browser attaches it because every request uses credentials: "include".

export type PowChallenge = {
    algorithm: "sha256";
    challenge: string;  // server-issued hex string
    difficulty: number; // required leading zero bits of SHA-256(`${challenge}:${nonce}`)
};

export type AuthResponse =
    | { status: "accept"; next: "otp"; otp?: { hint?: string; }; }
    | { status: "accept"; next: "pow"; pow: PowChallenge; }
    | { status: "accept"; next: "done"; redirect: string; }
    | { status: "reject"; reason: "generic" | "blocked"; message?: string; reference?: string; };

/* ------------------------------------------------------------------
   Small client-side state (nothing secret)
   ------------------------------------------------------------------ */

type Stash = { hint?: string; message?: string; reference?: string; };

const STASH_KEY = "selfauth:stash";
const RD_KEY = "selfauth:rd";

export function readStash(): Stash {
    try {
        return JSON.parse(sessionStorage.getItem(STASH_KEY) ?? "{}") as Stash;
    } catch {
        return {};
    }
}

function writeStash(next: Stash) {
    try {
        sessionStorage.setItem(STASH_KEY, JSON.stringify(next));
    } catch {
        /* storage unavailable, pages fall back to their defaults */
    }
}

export function clearStash() {
    try {
        sessionStorage.removeItem(STASH_KEY);
    } catch {
        /* ignore */
    }
}

/**
 * Remembers the `?rd=` return path Caddy put on the sign-in URL, so "try
 * again" / "start over" links can restore it. Returns it for the sign-in POST.
 * The server sanitises and owns the actual redirect; this is only a round trip.
 */
export function captureRd(): string | null {
    const rd = new URLSearchParams(window.location.search).get("rd");
    try {
        if (rd) sessionStorage.setItem(RD_KEY, rd);
        else sessionStorage.removeItem(RD_KEY);
    } catch {
        /* ignore */
    }
    return rd;
}

/** Link back to the sign-in page, keeping `?rd=` when we have one. */
export function homeHref(): string {
    let rd: string | null = null;
    try {
        rd = sessionStorage.getItem(RD_KEY);
    } catch {
        /* ignore */
    }
    return rd ? `${BASE}/?rd=${encodeURIComponent(rd)}` : `${BASE}/`;
}

function clearAll() {
    clearStash();
    try {
        sessionStorage.removeItem(RD_KEY);
    } catch {
        /* ignore */
    }
}

/* ------------------------------------------------------------------
   Network + response routing
   ------------------------------------------------------------------ */

export function isPow(v: any): v is PowChallenge {
    return (
        !!v &&
        v.algorithm === "sha256" &&
        typeof v.challenge === "string" &&
        Number.isInteger(v.difficulty) &&
        v.difficulty >= 0 &&
        v.difficulty <= 40
    );
}

export function isAuthResponse(v: any): v is AuthResponse {
    if (!v || typeof v !== "object") return false;
    if (v.status === "reject") return v.reason === "generic" || v.reason === "blocked";
    if (v.status !== "accept") return false;
    if (v.next === "otp" || v.next === "pow") return true;
    if (v.next === "done") return typeof v.redirect === "string";
    return false;
}

/**
 * POSTs JSON with cookies. Resolves to a validated AuthResponse, or null when
 * the body is not one we understand (the HTTP status is deliberately ignored,
 * the contract says the JSON body is what matters). Rejects only when the
 * server could not be reached.
 */
export async function postJson(url: string, body: unknown): Promise<AuthResponse | null> {
    const res = await fetch(url, {
        method: "POST",
        credentials: "include",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify(body),
    });
    try {
        const data = await res.json();
        return isAuthResponse(data) ? data : null;
    } catch {
        return null;
    }
}

// Only http(s) or same-origin paths. Which hosts are acceptable is the
// server's job; this just keeps `javascript:` and friends out.
function safeRedirect(raw: string): string | null {
    try {
        const url = new URL(raw, window.location.origin);
        return url.protocol === "https:" || url.protocol === "http:" ? url.toString() : null;
    } catch {
        return null;
    }
}

type Navigate = (to: string, options?: { replace?: boolean; }) => void;

export function applyResponse(res: AuthResponse | null, navigate: Navigate) {
    if (!res) {
        writeStash({ message: "SelfAuth sent a response this page does not understand." });
        navigate(`${BASE}/error`, { replace: true });
        return;
    }

    if (res.status === "reject") {
        writeStash({ message: res.message, reference: res.reference });
        navigate(res.reason === "blocked" ? `${BASE}/blocked` : `${BASE}/error`, { replace: true });
        return;
    }

    if (res.next === "otp") {
        writeStash({ hint: res.otp?.hint });
        navigate(`${BASE}/otp`, { replace: true });
    } else if (res.next === "pow") {
        clearStash();
        navigate(`${BASE}/pow`, { replace: true });
    } else {
        const target = safeRedirect(res.redirect);
        clearAll();
        if (target) {
            window.location.replace(target);
        } else {
            writeStash({ message: "SelfAuth returned an invalid redirect." });
            navigate(`${BASE}/error`, { replace: true });
        }
    }
}

/* ------------------------------------------------------------------
   Proof of work, solved in an inline Web Worker so the UI never freezes.
   (The server CSP allows `worker-src blob:` for exactly this.)
   ------------------------------------------------------------------ */

const WORKER_SRC = `
const enc = new TextEncoder();
function hasLeadingZeroBits(h, bits) {
  const full = bits >> 3;
  for (let i = 0; i < full; i++) if (h[i] !== 0) return false;
  const rem = bits & 7;
  return rem === 0 || (h[full] >> (8 - rem)) === 0;
}
self.onmessage = async (e) => {
  const { challenge, difficulty } = e.data;
  let nonce = 0;
  for (;;) {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(challenge + ":" + nonce)));
    if (hasLeadingZeroBits(digest, difficulty)) { self.postMessage({ done: true, nonce: String(nonce) }); return; }
    nonce++;
    if ((nonce & 2047) === 0) self.postMessage({ attempts: nonce });
  }
};`;

export function solvePow(ch: PowChallenge, onProgress: (attempts: number) => void) {
    const blobUrl = URL.createObjectURL(new Blob([WORKER_SRC], { type: "text/javascript" }));
    const worker = new Worker(blobUrl);
    URL.revokeObjectURL(blobUrl);

    const promise = new Promise<string>((resolve, reject) => {
        worker.onmessage = (e) => {
            if (e.data.done) {
                worker.terminate();
                resolve(e.data.nonce);
            } else {
                onProgress(e.data.attempts);
            }
        };
        worker.onerror = () => {
            worker.terminate();
            reject(new Error("worker failed"));
        };
        worker.postMessage({ challenge: ch.challenge, difficulty: ch.difficulty });
    });

    return { promise, cancel: () => worker.terminate() };
}

/* ------------------------------------------------------------------
   Presentational pieces
   ------------------------------------------------------------------ */

const ICONS = {
    lock: "M7 11V7a5 5 0 0 1 10 0v4M5 11h14a1 1 0 0 1 1 1v8a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1v-8a1 1 0 0 1 1-1Zm7 4v2",
    key: "M15 7a4 4 0 1 1-3.9 4.9L4 19v-3H1v-3h3l7.1-7.1A4 4 0 0 1 15 7Zm1 1h.01",
    cpu: "M9 3v2M15 3v2M9 19v2M15 19v2M3 9h2M3 15h2M19 9h2M19 15h2M7 5h10a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2Zm2 4h6v6H9V9Z",
    alert: "M12 9v4m0 4h.01M10.3 3.9 2.4 17.5A2 2 0 0 0 4.1 20.5h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z",
    ban: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM5.6 5.6l12.8 12.8",
    compass: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Zm3.5-12.5-2 5-5 2 2-5 5-2Z",
} as const;

export type IconName = keyof typeof ICONS;
export type Tone = "accent" | "red" | "peach" | "blue" | "neutral";

export function Icon(props: { name: IconName; }) {
    return (
        <svg
            viewBox="0 0 24 24"
            fill="none"
            stroke="currentColor"
            stroke-width="1.75"
            stroke-linecap="round"
            stroke-linejoin="round"
            aria-hidden="true"
        >
            <path d={ICONS[props.name]} />
        </svg>
    );
}

export function Spinner(props: { large?: boolean; }) {
    return <span class={props.large ? "sa-spinner sa-spinner--lg" : "sa-spinner"} aria-hidden="true" />;
}

export function Alert(props: { children?: JSX.Element; }) {
    return (
        <div class="sa-alert" role="alert">
            <Icon name="alert" />
            <div>{props.children}</div>
        </div>
    );
}

export function Shell(props: {
    icon: IconName;
    title: string;
    subtitle?: JSX.Element;
    tone?: Tone;
    children?: JSX.Element;
}) {
    return (
        <div class="sa-stage">
            <section class="sa-card" data-tone={props.tone ?? "accent"} aria-labelledby="sa-title">
                <div class="sa-brand">SelfAuth</div>
                <header class="sa-head">
                    <div class="sa-icon">
                        <Icon name={props.icon} />
                    </div>
                    <h1 class="sa-title" id="sa-title">{props.title}</h1>
                    {props.subtitle ? <p class="sa-sub">{props.subtitle}</p> : null}
                </header>
                {props.children}
            </section>
            <p class="sa-foot">jelius.dev</p>
        </div>
    );
}
