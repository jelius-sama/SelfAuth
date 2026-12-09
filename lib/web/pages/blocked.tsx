/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import { Shell, readStash } from "./_shared";

export default function Blocked() {
    const stash = readStash();
    // Gateway redirect: /_selfauth/blocked?ref=<reference>; API rejects use the stash.
    const reference = new URLSearchParams(window.location.search).get("ref") ?? stash.reference;

    return (
        <Shell
            icon="ban"
            tone="red"
            title="Access blocked"
            subtitle={
                stash.message ??
                "SelfAuth has blocked this request. Trying again won't change that. Contact the administrator if you think this is a mistake."
            }
        >
            {reference ? (
                <p class="sa-hint">
                    Quote this reference to the administrator: <span class="sa-code">{reference}</span>
                </p>
            ) : null}
        </Shell>
    );
}
