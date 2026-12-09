/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import { createSignal } from "solid-js";
import { useNavigate } from "@solidjs/router";
import { Alert, Shell, Spinner, EP, applyResponse, captureRd, clearStash, postJson } from "./_shared";

export default function SignIn() {
    const navigate = useNavigate();
    // Return path from Caddy (/_selfauth/?rd=...). Forwarded on the POST so the
    // server doesn't depend on the Referer header alone.
    const rd = captureRd();
    const signInUrl = rd ? `${EP.signIn}?rd=${encodeURIComponent(rd)}` : EP.signIn;

    const [pending, setPending] = createSignal(false);
    const [problem, setProblem] = createSignal<string | null>(null);
    const [reveal, setReveal] = createSignal(false);

    const onSubmit = async (e: Event & { currentTarget: HTMLFormElement; }) => {
        e.preventDefault();
        if (pending()) return;

        const form = new FormData(e.currentTarget);
        const email = String(form.get("email") ?? "").trim();
        const password = String(form.get("password") ?? "");

        setProblem(null);
        setPending(true);
        clearStash();

        try {
            const res = await postJson(signInUrl, { email, password });
            applyResponse(res, navigate);
        } catch {
            // Server unreachable: stay here so the person can retry.
            setProblem("Can't reach SelfAuth. Check your connection and try again.");
            setPending(false);
        }
    };

    return (
        <Shell icon="lock" title="Sign in" subtitle="One sign-in for every service on jelius.dev.">
            <form class="sa-form" onSubmit={onSubmit} aria-busy={pending() ? "true" : "false"}>
                {problem() ? <Alert>{problem()}</Alert> : null}

                <div class="sa-field">
                    <label class="sa-label" for="email">Email</label>
                    <input
                        class="sa-input"
                        id="email"
                        name="email"
                        type="email"
                        autocomplete="username"
                        autocapitalize="none"
                        spellcheck={false}
                        maxlength={254}
                        required
                        disabled={pending()}
                    />
                </div>

                <div class="sa-field">
                    <label class="sa-label" for="password">Password</label>
                    <div class="sa-input-wrap">
                        <input
                            class="sa-input"
                            id="password"
                            name="password"
                            type={reveal() ? "text" : "password"}
                            autocomplete="current-password"
                            maxlength={256}
                            required
                            disabled={pending()}
                        />
                        <button
                            class="sa-reveal"
                            type="button"
                            aria-controls="password"
                            aria-pressed={reveal() ? "true" : "false"}
                            onClick={() => setReveal((v) => !v)}
                        >
                            {reveal() ? "Hide" : "Show"}
                        </button>
                    </div>
                </div>

                <button class="sa-btn" type="submit" disabled={pending()}>
                    {pending() ? (
                        <>
                            <Spinner /> Signing in…
                        </>
                    ) : (
                        "Sign in"
                    )}
                </button>
            </form>
        </Shell>
    );
}
