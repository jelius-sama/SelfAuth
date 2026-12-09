/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

#ifndef SESSION_MIGRATION_003_
#define SESSION_MIGRATION_003_

// SSO sessions (the selfauth_auth cookie). Only the SHA-256 of the cookie
// value is stored. session_stepups records the extra PoW/OTP proofs a
// session has completed for a specific service, with their own expiry.
static const char *SESSION_MIGRATION_003 =
    "BEGIN;\n"
    "CREATE TABLE sessions (\n"
    "    id              INTEGER PRIMARY KEY,\n"
    "    token_hash      BLOB    NOT NULL UNIQUE,\n"
    "    user_id         INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,\n"
    "    created_at      INTEGER NOT NULL DEFAULT (unixepoch()),\n"
    "    last_seen_at    INTEGER NOT NULL DEFAULT (unixepoch()),\n"
    "    expires_at      INTEGER NOT NULL,\n"
    "    revoked_at      INTEGER,\n"
    "    revoked_reason  TEXT,\n"
    "    ip              TEXT,\n"
    "    user_agent      TEXT\n"
    ") STRICT;\n"
    "CREATE INDEX idx_sessions_user    ON sessions(user_id);\n"
    "CREATE INDEX idx_sessions_expires ON sessions(expires_at);\n"
    "\n"
    "CREATE TABLE session_stepups (\n"
    "    session_id    INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,\n"
    "    service_id    INTEGER NOT NULL REFERENCES services(id) ON DELETE CASCADE,\n"
    "    kind          TEXT    NOT NULL CHECK (kind IN ('pow', 'otp')),\n"
    "    satisfied_at  INTEGER NOT NULL DEFAULT (unixepoch()),\n"
    "    expires_at    INTEGER NOT NULL,\n"
    "    PRIMARY KEY (session_id, service_id, kind)\n"
    ") STRICT, WITHOUT ROWID;\n"
    "PRAGMA user_version = 3;\n"
    "COMMIT;\n";

#endif // SESSION_MIGRATION_003_
