/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import { createSignal } from "solid-js";
import { useNavigate } from "@solidjs/router";
import { Alert, Shell, Spinner, EP, applyResponse, homeHref, postJson, readStash } from "./_shared";

export default function Otp() {
    const navigate = useNavigate();
    // Only present when we arrived from a sign-in/PoW response. On a cold load
    // (step-up redirect from the gateway) the default text is used.
    const hint = readStash().hint;
    const [pending, setPending] = createSignal(false);
    const [problem, setProblem] = createSignal<string | null>(null);

    const onSubmit = async (e: Event & { currentTarget: HTMLFormElement; }) => {
        e.preventDefault();
        if (pending()) return;

        const form = new FormData(e.currentTarget);
        const code = String(form.get("code") ?? "").replace(/\s+/g, "");

        setProblem(null);
        setPending(true);

        try {
            // The HttpOnly selfauth_flow cookie identifies the flow.
            const res = await postJson(EP.otp, { code });
            applyResponse(res, navigate);
        } catch {
            setProblem("Can't reach SelfAuth. Check your connection and try again.");
            setPending(false);
        }
    };

    return (
        <Shell
            icon="key"
            title="Enter your code"
            subtitle={hint ?? "Enter the 6-digit code we emailed you to continue."}
        >
            <form class="sa-form" onSubmit={onSubmit} aria-busy={pending() ? "true" : "false"}>
                {problem() ? <Alert>{problem()}</Alert> : null}

                <div class="sa-field">
                    <label class="sa-label" for="code">One-time code</label>
                    <input
                        class="sa-input sa-otp"
                        id="code"
                        name="code"
                        type="text"
                        inputmode="numeric"
                        autocomplete="one-time-code"
                        pattern="[0-9 ]*"
                        placeholder="000000"
                        maxlength={12}
                        required
                        disabled={pending()}
                        ref={(el: HTMLInputElement) => queueMicrotask(() => el.focus())}
                    />
                    <p class="sa-hint">Codes expire after 5 minutes.</p>
                </div>

                <button class="sa-btn" type="submit" disabled={pending()}>
                    {pending() ? (
                        <>
                            <Spinner /> Verifying…
                        </>
                    ) : (
                        "Verify code"
                    )}
                </button>

                <a class="sa-btn sa-btn--ghost" href={homeHref()}>Start over</a>
            </form>
        </Shell>
    );
}
