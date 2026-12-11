/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import Cutil
import SQLite

private enum CleanupRetention {
    static let flowGraceSeconds: Swift.Int64 = 3600  // 1 hour past expiry
    static let stepupGraceSeconds: Swift.Int64 = 3600  // 1 hour past expiry
    static let expiredSessionGraceSeconds: Swift.Int64 = 24 * 3600  // 24 hours past expiry
    static let revokedSessionRetentionSeconds: Swift.Int64 = 7 * 86400  // 7 days after revocation
    static let authEventRetentionSeconds: Swift.Int64 = 90 * 86400  // 90 days of audit history
}

private func execCleanup(
    _ db: OpaquePointer,
    sql: Swift.String,
    bindings: Array<Swift.Int64>
) -> Optional<Swift.String> {
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        let msg = AuthHelpers.sqliteErrorMessage(db)
        if let stmt { sqlite3_finalize(stmt) }
        return msg
    }
    defer { sqlite3_finalize(validStmt) }

    for i in 0..<bindings.count {
        _ = sqlite3_bind_int64(validStmt, Swift.Int32(i + 1), bindings[i])
    }

    guard sqlite3_step(validStmt) == SQLITE_DONE else {
        return AuthHelpers.sqliteErrorMessage(db)
    }
    return nil
}

/// Idempotently prunes expired flows, challenges, step-ups, sessions, and aged audit events.
/// Safe to run on startup, on a periodic schedule, or manually at any time.
@c internal func cleanup_expired_auth_state() -> Result {
    guard let db = Database.conn else {
        return result.err("cleanupExpiredAuthState: database connection is nil")
    }

    // 1. Expired PoW challenges (or those belonging to expired flows)
    let deletePowSQL: Swift.String = """
        DELETE FROM pow_challenges
        WHERE expires_at <= unixepoch() - ?1
           OR flow_id IN (
               SELECT id FROM auth_flows WHERE expires_at <= unixepoch() - ?1
           );
        """
    if let err = execCleanup(db, sql: deletePowSQL, bindings: [CleanupRetention.flowGraceSeconds]) {
        return result.err("cleanupExpiredAuthState (pow_challenges): \(err)")
    }

    // 2. Expired OTP challenges (or those belonging to expired flows)
    let deleteOtpSQL: Swift.String = """
        DELETE FROM otp_challenges
        WHERE expires_at <= unixepoch() - ?1
           OR flow_id IN (
               SELECT id FROM auth_flows WHERE expires_at <= unixepoch() - ?1
           );
        """
    if let err = execCleanup(db, sql: deleteOtpSQL, bindings: [CleanupRetention.flowGraceSeconds]) {
        return result.err("cleanupExpiredAuthState (otp_challenges): \(err)")
    }

    // 3. Expired auth flows (covers pending, complete, failed, and blocked once past grace)
    let deleteFlowsSQL: Swift.String = """
        DELETE FROM auth_flows
        WHERE expires_at <= unixepoch() - ?1;
        """
    if let err = execCleanup(db, sql: deleteFlowsSQL, bindings: [CleanupRetention.flowGraceSeconds])
    {
        return result.err("cleanupExpiredAuthState (auth_flows): \(err)")
    }

    // 4. Expired step-up grants (and any attached to sessions about to be pruned)
    let deleteStepupsSQL: Swift.String = """
        DELETE FROM session_stepups
        WHERE expires_at <= unixepoch() - ?1
           OR session_id IN (
               SELECT id FROM sessions
               WHERE expires_at <= unixepoch() - ?2
                  OR (revoked_at IS NOT NULL AND revoked_at <= unixepoch() - ?3)
           );
        """
    if let err = execCleanup(
        db,
        sql: deleteStepupsSQL,
        bindings: [
            CleanupRetention.stepupGraceSeconds,
            CleanupRetention.expiredSessionGraceSeconds,
            CleanupRetention.revokedSessionRetentionSeconds,
        ]
    ) {
        return result.err("cleanupExpiredAuthState (session_stepups): \(err)")
    }

    // 5. Expired and aged revoked sessions (guarded against any lingering flow reference)
    let deleteSessionsSQL: Swift.String = """
        DELETE FROM sessions
        WHERE (
            expires_at <= unixepoch() - ?1
            OR (revoked_at IS NOT NULL AND revoked_at <= unixepoch() - ?2)
        )
        AND id NOT IN (
            SELECT session_id FROM auth_flows WHERE session_id IS NOT NULL
        );
        """
    if let err = execCleanup(
        db,
        sql: deleteSessionsSQL,
        bindings: [
            CleanupRetention.expiredSessionGraceSeconds,
            CleanupRetention.revokedSessionRetentionSeconds,
        ]
    ) {
        return result.err("cleanupExpiredAuthState (sessions): \(err)")
    }

    // 6. Aged audit events (90-day retention; well outside the 15-minute rate-limit windows)
    let deleteEventsSQL: Swift.String = """
        DELETE FROM auth_events
        WHERE at <= unixepoch() - ?1;
        """
    if let err = execCleanup(
        db,
        sql: deleteEventsSQL,
        bindings: [CleanupRetention.authEventRetentionSeconds]
    ) {
        return result.err("cleanupExpiredAuthState (auth_events): \(err)")
    }

    // 7. Lightweight SQLite query-planner maintenance
    _ = sqlite3_exec(db, "PRAGMA optimize;", nil, nil, nil)

    return result.ok_ptr(nil)
}
