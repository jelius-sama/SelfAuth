/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import { EP, Shell, clearStash, homeHref, readStash } from "./_shared";

export default function ErrorPage() {
    const { message, reference } = readStash();
    // Gateway redirect for a signed-in user without access: /_selfauth/error?reason=forbidden
    const forbidden = new URLSearchParams(window.location.search).get("reason") === "forbidden";

    const switchAccount = async () => {
        try {
            await fetch(EP.logout, { method: "POST", credentials: "include" });
        } catch {
            /* go to sign-in regardless */
        }
        window.location.assign(homeHref());
    };

    if (forbidden) {
        return (
            <Shell
                icon="ban"
                tone="peach"
                title="No access"
                subtitle="You're signed in, but your account isn't allowed to use this service."
            >
                <div class="sa-actions">
                    <button class="sa-btn" type="button" onClick={switchAccount}>
                        Sign out and switch account
                    </button>
                </div>
            </Shell>
        );
    }

    return (
        <Shell
            icon="alert"
            tone="red"
            title="Couldn't sign you in"
            subtitle={message ?? "SelfAuth couldn't complete this sign-in. Check your details and try again."}
        >
            {reference ? (
                <p class="sa-hint">
                    Reference <span class="sa-code">{reference}</span>
                </p>
            ) : null}
            <div class="sa-actions">
                <a class="sa-btn" href={homeHref()} onClick={() => clearStash()}>Try again</a>
            </div>
        </Shell>
    );
}
