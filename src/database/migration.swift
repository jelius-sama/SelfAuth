/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import SQLite

let migrations: Array<UnsafePointer<CChar>> = [
    USER_MIGRATION_001,
    SERVICE_MIGRATION_002,
    SESSION_MIGRATION_003,
    FLOW_MIGRATION_004,
    SECURITY_MIGRATION_005,
    APIKEY_MIGRATION_006,
    AUTH_CONFIG_MIGRATION_007,
]
