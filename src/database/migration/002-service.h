/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

#ifndef SERVICE_MIGRATION_002_
#define SERVICE_MIGRATION_002_

// Services reachable through the gateway, resolved from the Host header.
// require_pow / require_otp drive the extra steps for sensitive hosts
// (e.g. the admin dashboard). user_services is the access mapping.
static const char *SERVICE_MIGRATION_002 =
    "BEGIN;\n"
    "CREATE TABLE services (\n"
    "    id                  INTEGER PRIMARY KEY,\n"
    "    slug                TEXT    NOT NULL UNIQUE,\n"
    "    name                TEXT    NOT NULL,\n"
    "    host                TEXT    NOT NULL COLLATE NOCASE UNIQUE,\n"
    "    upstream_url        TEXT    NOT NULL,\n"
    "    require_pow         INTEGER NOT NULL DEFAULT 0\n"
    "                                CHECK (require_pow IN (0, 1)),\n"
    "    pow_difficulty      INTEGER CHECK (pow_difficulty IS NULL\n"
    "                                OR pow_difficulty BETWEEN 1 AND 40),\n"
    "    require_otp         INTEGER NOT NULL DEFAULT 0\n"
    "                                CHECK (require_otp IN (0, 1)),\n"
    "    stepup_ttl_seconds  INTEGER NOT NULL DEFAULT 900\n"
    "                                CHECK (stepup_ttl_seconds > 0),\n"
    "    enabled             INTEGER NOT NULL DEFAULT 1\n"
    "                                CHECK (enabled IN (0, 1)),\n"
    "    created_at          INTEGER NOT NULL DEFAULT (unixepoch()),\n"
    "    updated_at          INTEGER NOT NULL DEFAULT (unixepoch())\n"
    ") STRICT;\n"
    "\n"
    "CREATE TABLE user_services (\n"
    "    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,\n"
    "    service_id  INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,\n"
    "    created_at  INTEGER NOT NULL DEFAULT (unixepoch()),\n"
    "    PRIMARY KEY (user_id, service_id)\n"
    ") STRICT, WITHOUT ROWID;\n"
    "PRAGMA user_version = 2;\n"
    "COMMIT;\n";

#endif // SERVICE_MIGRATION_002_
