/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

#ifndef USER_MIGRATION_001_
#define USER_MIGRATION_001_

// Users. The primary user is upserted from the config file at boot
// (source = 'config'); additional users can be added with source = 'manual'.
// password_hash holds an Argon2id PHC string, never a plaintext password.
// Timestamps are unix epoch seconds (UTC). Requires SQLite >= 3.38.
static const char *USER_MIGRATION_001 =
    "BEGIN;\n"
    "CREATE TABLE users (\n"
    "    id                  INTEGER PRIMARY KEY,\n"
    "    username            TEXT    NOT NULL COLLATE NOCASE UNIQUE,\n"
    "    email               TEXT    NOT NULL COLLATE NOCASE UNIQUE,\n"
    "    display_name        TEXT,\n"
    "    password_hash       TEXT    NOT NULL,\n"
    "    role                TEXT    NOT NULL DEFAULT 'user'\n"
    "                                CHECK (role IN ('admin', 'user')),\n"
    "    status              TEXT    NOT NULL DEFAULT 'active'\n"
    "                                CHECK (status IN ('active', 'disabled')),\n"
    "    source              TEXT    NOT NULL DEFAULT 'manual'\n"
    "                                CHECK (source IN ('config', 'manual')),\n"
    "    totp_secret         BLOB,\n"
    "    totp_enabled        INTEGER NOT NULL DEFAULT 0\n"
    "                                CHECK (totp_enabled IN (0, 1)),\n"
    "    totp_last_step      INTEGER,\n"
    "    failed_login_count  INTEGER NOT NULL DEFAULT 0,\n"
    "    locked_until        INTEGER,\n"
    "    last_login_at       INTEGER,\n"
    "    created_at          INTEGER NOT NULL DEFAULT (unixepoch()),\n"
    "    updated_at          INTEGER NOT NULL DEFAULT (unixepoch())\n"
    ") STRICT;\n"
    "PRAGMA user_version = 1;\n"
    "COMMIT;\n";

#endif // USER_MIGRATION_001_
