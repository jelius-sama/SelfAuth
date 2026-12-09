/*
- SPDX-License-Identifier: AGPL-3.0-or-later
- Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

#ifndef SECURITY_MIGRATION_005_
#define SECURITY_MIGRATION_005_

// blocks: hard blocks that produce reason:"blocked". expires_at NULL means
// permanent. reference is the short ID shown to the user on /blocked.
// auth_events: append-only audit trail and the data source for rate limits.
// Rows outlive users/flows/services (foreign keys become NULL, not deleted).
static const char *SECURITY_MIGRATION_005 =
    "BEGIN;\n"
    "CREATE TABLE blocks (\n"
    "    id          INTEGER PRIMARY KEY,\n"
    "    ip          TEXT,\n"
    "    user_id     INTEGER REFERENCES users(id) ON DELETE CASCADE,\n"
    "    reason      TEXT    NOT NULL,\n"
    "    reference   TEXT    NOT NULL UNIQUE,\n"
    "    created_at  INTEGER NOT NULL DEFAULT (unixepoch()),\n"
    "    expires_at  INTEGER,\n"
    "    lifted_at   INTEGER,\n"
    "    CHECK (ip IS NOT NULL OR user_id IS NOT NULL)\n"
    ") STRICT;\n"
    "CREATE INDEX idx_blocks_ip   ON blocks(ip)      WHERE ip IS NOT NULL;\n"
    "CREATE INDEX idx_blocks_user ON blocks(user_id) WHERE user_id IS NOT "
    "NULL;\n"
    "\n"
    "CREATE TABLE auth_events (\n"
    "    id              INTEGER PRIMARY KEY,\n"
    "    at              INTEGER NOT NULL DEFAULT (unixepoch()),\n"
    "    kind            TEXT    NOT NULL CHECK (kind IN (\n"
    "                        'sign_in_ok', 'sign_in_fail',\n"
    "                        'pow_issued', 'pow_ok', 'pow_fail',\n"
    "                        'otp_issued', 'otp_ok', 'otp_fail',\n"
    "                        'blocked', 'logout', 'session_revoked')),\n"
    "    user_id         INTEGER REFERENCES users(id)      ON DELETE SET "
    "NULL,\n"
    "    flow_id         INTEGER REFERENCES auth_flows(id) ON DELETE SET "
    "NULL,\n"
    "    service_id      INTEGER REFERENCES services(id)   ON DELETE SET "
    "NULL,\n"
    "    username_tried  TEXT,\n"
    "    ip              TEXT,\n"
    "    user_agent      TEXT,\n"
    "    detail          TEXT\n"
    ") STRICT;\n"
    "CREATE INDEX idx_events_ip_at   ON auth_events(ip, at);\n"
    "CREATE INDEX idx_events_user_at ON auth_events(user_id, at);\n"
    "PRAGMA user_version = 5;\n"
    "COMMIT;\n";

#endif // SECURITY_MIGRATION_005_
