/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import Handler

let Handler = HandlerNamespace(
    initialize: init_handler,
    web: WebHandler,
    auth: AuthHandler,
)

func init_handler() {
}
