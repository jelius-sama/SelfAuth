/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

#ifndef APIKEY_MIGRATION_006_
#define APIKEY_MIGRATION_006_

// Internal API keys for native / third-party integrations. The full key is
// shown once at creation; only its SHA-256 is stored. key_prefix (the first
// few characters) allows lookup and display. api_key_services scopes a key
// to specific services (no rows = no access).
static const char *APIKEY_MIGRATION_006 =
    "BEGIN;\n"
    "CREATE TABLE api_keys (\n"
    "    id            INTEGER PRIMARY KEY,\n"
    "    user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,\n"
    "    name          TEXT    NOT NULL,\n"
    "    key_prefix    TEXT    NOT NULL UNIQUE,\n"
    "    key_hash      BLOB    NOT NULL UNIQUE,\n"
    "    created_at    INTEGER NOT NULL DEFAULT (unixepoch()),\n"
    "    last_used_at  INTEGER,\n"
    "    expires_at    INTEGER,\n"
    "    revoked_at    INTEGER\n"
    ") STRICT;\n"
    "CREATE INDEX idx_api_keys_user ON api_keys(user_id);\n"
    "\n"
    "CREATE TABLE api_key_services (\n"
    "    api_key_id  INTEGER NOT NULL REFERENCES api_keys(id) ON DELETE CASCADE,\n"
    "    service_id  INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,\n"
    "    PRIMARY KEY (api_key_id, service_id)\n"
    ") STRICT, WITHOUT ROWID;\n"
    "PRAGMA user_version = 6;\n"
    "COMMIT;\n";

#endif // APIKEY_MIGRATION_006_
