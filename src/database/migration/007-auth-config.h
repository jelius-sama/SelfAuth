/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

#ifndef AUTH_CONFIG_MIGRATION_007_
#define AUTH_CONFIG_MIGRATION_007_

static const char *AUTH_CONFIG_MIGRATION_007=
    "BEGIN;\n"
    "CREATE TABLE IF NOT EXISTS auth_config (\n"
    "    id                              INTEGER PRIMARY KEY CHECK (id = 1),\n"
    "    session_ttl_seconds             INTEGER NOT NULL DEFAULT 604800 CHECK\n"
    "    (session_ttl_seconds >= 300), session_max_lifetime_seconds    INTEGER\n"
    "    DEFAULT 2592000, session_sliding_enabled         INTEGER NOT NULL\n"
    "    DEFAULT 1       CHECK (session_sliding_enabled IN (0, 1)),\n"
    "    session_renew_threshold_seconds INTEGER NOT NULL DEFAULT 3600 CHECK\n"
    "    (session_renew_threshold_seconds >= 60), updated_at INTEGER NOT NULL\n"
    "    DEFAULT (unixepoch()), CHECK (\n"
    "        session_max_lifetime_seconds IS NULL\n"
    "        OR session_max_lifetime_seconds >= session_ttl_seconds\n"
    "    )\n"
    ") STRICT;\n"

    "INSERT OR IGNORE INTO auth_config (id) VALUES (1);\n"
    "PRAGMA user_version = 7;\n"
    "COMMIT;\n";

#endif // AUTH_CONFIG_MIGRATION_007_
