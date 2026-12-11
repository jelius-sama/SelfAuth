/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import Cutil
import SQLite
import Shim

private enum PowLimits {
    static let maxChallengeAttempts: Swift.Int32 = 10
    static let otpWindowSeconds: Swift.Int64 = 15 * 60
    static let maxOtpPerWindow: Swift.Int64 = 5
}

private struct PowFlowContext {
    var flowId: Swift.Int64
    var userId: Swift.Int64
    var sessionId: Optional<Swift.Int64>
    var serviceId: Swift.Int64
    var returnUrl: Swift.String
    var powRequired: Swift.Bool
    var powSatisfied: Swift.Bool
    var otpRequired: Swift.Bool
    var otpSatisfied: Swift.Bool
    var userEmail: Swift.String
    var userStatus: Swift.String
    var serviceName: Swift.String
    var serviceHost: Swift.String
    var serviceEnabled: Swift.Bool
    var stepupTtlSeconds: Swift.Int64
}

private struct ActivePowChallenge {
    var id: Swift.Int64
    var challenge: Swift.String
    var algorithm: Swift.String
    var difficulty: Swift.Int
    var attempts: Swift.Int32
}

private func getHeader(_ ctx: OpaquePointer, _ name: Swift.String) -> Optional<Swift.String> {
    var raw = Server.header(ctx, name)
    defer {
        if raw.data != nil {
            string.destroy(&raw)
        }
    }
    guard raw.data != nil && raw.len != 0 else {
        return nil
    }
    return String.into(raw)
}

private func sendJSON(_ ctx: OpaquePointer, status: Swift.UInt16, body: Swift.String) {
    Server.setHeader(ctx, "Cache-Control", "no-store")
    Server.json(ctx, status, body, body.utf8.count)
}

private func sendGenericReject(
    _ ctx: OpaquePointer,
    status: Swift.UInt16,
    message: Optional<Swift.String> = nil
) {
    let body: Swift.String
    if let message, !message.isEmpty {
        body =
            "{\"status\":\"reject\",\"reason\":\"generic\",\"message\":\"\(AuthHelpers.escapeJSON(message))\"}"
    } else {
        body = "{\"status\":\"reject\",\"reason\":\"generic\"}"
    }
    sendJSON(ctx, status: status, body: body)
}

private func sendBlockedReject(_ ctx: OpaquePointer, reference: Swift.String) {
    let escapedRef = AuthHelpers.escapeJSON(reference)
    sendJSON(
        ctx,
        status: 403,
        body: "{\"status\":\"reject\",\"reason\":\"blocked\",\"reference\":\"\(escapedRef)\"}"
    )
}

private func columnText(_ stmt: OpaquePointer, _ index: Swift.Int32) -> Swift.String {
    if let ptr = sqlite3_column_text(stmt, index) {
        let rawPtr = UnsafeRawPointer(ptr).assumingMemoryBound(to: CChar.self)
        return Swift.String(cString: rawPtr)
    }
    return ""
}

private func trimASCII(_ s: Swift.String) -> Swift.String {
    var start = s.startIndex
    var end = s.endIndex
    while start < end {
        let c = s[start]
        if c == " " || c == "\t" || c == "\n" || c == "\r" {
            start = s.index(after: start)
        } else {
            break
        }
    }
    while end > start {
        let prev = s.index(before: end)
        let c = s[prev]
        if c == " " || c == "\t" || c == "\n" || c == "\r" {
            end = prev
        } else {
            break
        }
    }
    return Swift.String(s[start..<end])
}

private func extractClientIp(_ ctx: OpaquePointer) -> Optional<Swift.String> {
    if let xff = getHeader(ctx, "X-Forwarded-For"), !xff.isEmpty {
        if let comma = xff.firstIndex(of: ",") {
            let first = trimASCII(Swift.String(xff[..<comma]))
            if !first.isEmpty { return first }
        } else {
            let trimmed = trimASCII(xff)
            if !trimmed.isEmpty { return trimmed }
        }
    }
    if let realIp = getHeader(ctx, "X-Real-IP") {
        let trimmed = trimASCII(realIp)
        if !trimmed.isEmpty { return trimmed }
    }
    return nil
}

private func stripPort(_ host: Swift.String) -> Swift.String {
    if let colon = host.lastIndex(of: ":") {
        let candidate = Swift.String(host[..<colon])
        if !candidate.isEmpty {
            return candidate
        }
    }
    return host
}

private func hostMatches(_ requestHost: Swift.String, serviceHost: Swift.String) -> Swift.Bool {
    let reqLower = requestHost.lowercased()
    let svcLower = serviceHost.lowercased()
    if reqLower == svcLower {
        return true
    }
    return stripPort(reqLower) == svcLower
}

private func cookieDomain(for host: Swift.String) -> Swift.String {
    let lower = stripPort(host).lowercased()
    if lower == "jelius.dev" || lower.hasSuffix(".jelius.dev") {
        return ".jelius.dev"
    }
    return ""
}

private func buildRedirectUrl(_ ctx: OpaquePointer, serviceHost: Swift.String, path: Swift.String)
    -> Swift.String
{
    let scheme: Swift.String
    if let proto = getHeader(ctx, "X-Forwarded-Proto") {
        let lower = trimASCII(proto).lowercased()
        scheme = (lower == "http" || lower == "https") ? lower : "https"
    } else {
        let lowerHost = serviceHost.lowercased()
        if lowerHost == "localhost" || lowerHost.hasPrefix("localhost:")
            || lowerHost == "127.0.0.1" || lowerHost.hasPrefix("127.0.0.1:")
        {
            scheme = "http"
        } else {
            scheme = "https"
        }
    }
    return "\(scheme)://\(serviceHost)\(path)"
}

private func queryActiveIpBlock(_ db: OpaquePointer, ip: Swift.String) -> Optional<Swift.String> {
    let sql: Swift.String = """
        SELECT reference FROM blocks
        WHERE ip = ?1
          AND lifted_at IS NULL
          AND (expires_at IS NULL OR expires_at > unixepoch())
        LIMIT 1;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return nil
    }
    defer { sqlite3_finalize(validStmt) }

    _ = ip.withCString { sqlite3_bind_text(validStmt, 1, $0, -1, sqliteTransient) }
    return sqlite3_step(validStmt) == SQLITE_ROW ? columnText(validStmt, 0) : nil
}

private func queryActiveUserBlock(_ db: OpaquePointer, userId: Swift.Int64) -> Optional<
    Swift.String
> {
    let sql: Swift.String = """
        SELECT reference FROM blocks
        WHERE user_id = ?1
          AND lifted_at IS NULL
          AND (expires_at IS NULL OR expires_at > unixepoch())
        LIMIT 1;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return nil
    }
    defer { sqlite3_finalize(validStmt) }

    _ = sqlite3_bind_int64(validStmt, 1, userId)
    return sqlite3_step(validStmt) == SQLITE_ROW ? columnText(validStmt, 0) : nil
}

private func queryPendingFlow(_ db: OpaquePointer, tokenHash: Array<Swift.UInt8>)
    -> Optional<PowFlowContext>
{
    let sql: Swift.String = """
        SELECT f.id, f.user_id, f.session_id, f.service_id, COALESCE(f.return_url, '/'),
               f.pow_required, f.pow_satisfied_at, f.otp_required, f.otp_satisfied_at,
               u.email, u.status,
               s.name, s.host, s.enabled, s.stepup_ttl_seconds
        FROM auth_flows f
        JOIN users u ON u.id = f.user_id
        JOIN services s ON s.id = f.service_id
        WHERE f.token_hash = ?1
          AND f.state = 'pending'
          AND f.expires_at > unixepoch()
        LIMIT 1;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return nil
    }
    defer { sqlite3_finalize(validStmt) }

    _ = AuthHelpers.bindBlob(validStmt, 1, tokenHash)
    guard sqlite3_step(validStmt) == SQLITE_ROW else {
        return nil
    }

    let sessionId: Optional<Swift.Int64> =
        sqlite3_column_type(validStmt, 2) == SQLITE_NULL
        ? nil : sqlite3_column_int64(validStmt, 2)

    return PowFlowContext(
        flowId: sqlite3_column_int64(validStmt, 0),
        userId: sqlite3_column_int64(validStmt, 1),
        sessionId: sessionId,
        serviceId: sqlite3_column_int64(validStmt, 3),
        returnUrl: AuthHelpers.sanitizeReturnPath(columnText(validStmt, 4)),
        powRequired: sqlite3_column_int(validStmt, 5) != 0,
        powSatisfied: sqlite3_column_type(validStmt, 6) != SQLITE_NULL,
        otpRequired: sqlite3_column_int(validStmt, 7) != 0,
        otpSatisfied: sqlite3_column_type(validStmt, 8) != SQLITE_NULL,
        userEmail: columnText(validStmt, 9),
        userStatus: columnText(validStmt, 10),
        serviceName: columnText(validStmt, 11),
        serviceHost: columnText(validStmt, 12),
        serviceEnabled: sqlite3_column_int(validStmt, 13) != 0,
        stepupTtlSeconds: sqlite3_column_int64(validStmt, 14)
    )
}

private func queryPendingPowChallenge(_ db: OpaquePointer, flowId: Swift.Int64)
    -> Optional<ActivePowChallenge>
{
    let sql: Swift.String = """
        SELECT id, challenge, algorithm, difficulty, attempts
        FROM pow_challenges
        WHERE flow_id = ?1
          AND solved_at IS NULL
          AND expires_at > unixepoch()
        ORDER BY id DESC
        LIMIT 1;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return nil
    }
    defer { sqlite3_finalize(validStmt) }

    _ = sqlite3_bind_int64(validStmt, 1, flowId)
    guard sqlite3_step(validStmt) == SQLITE_ROW else {
        return nil
    }

    return ActivePowChallenge(
        id: sqlite3_column_int64(validStmt, 0),
        challenge: columnText(validStmt, 1),
        algorithm: columnText(validStmt, 2),
        difficulty: Swift.Int(sqlite3_column_int(validStmt, 3)),
        attempts: sqlite3_column_int(validStmt, 4)
    )
}

private func querySessionActive(_ db: OpaquePointer, sessionId: Swift.Int64, userId: Swift.Int64)
    -> Swift.Bool
{
    let sql: Swift.String = """
        SELECT 1 FROM sessions
        WHERE id = ?1 AND user_id = ?2
          AND revoked_at IS NULL
          AND expires_at > unixepoch()
        LIMIT 1;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return false
    }
    defer { sqlite3_finalize(validStmt) }

    _ = sqlite3_bind_int64(validStmt, 1, sessionId)
    _ = sqlite3_bind_int64(validStmt, 2, userId)
    return sqlite3_step(validStmt) == SQLITE_ROW
}

private func countRecentOtpIssued(
    _ db: OpaquePointer,
    userId: Swift.Int64,
    windowSeconds: Swift.Int64
) -> Swift.Int64 {
    let sql: Swift.String = """
        SELECT COUNT(*) FROM auth_events
        WHERE kind = 'otp_issued' AND user_id = ?1 AND at > unixepoch() - ?2;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return 0
    }
    defer { sqlite3_finalize(validStmt) }

    _ = sqlite3_bind_int64(validStmt, 1, userId)
    _ = sqlite3_bind_int64(validStmt, 2, windowSeconds)
    return sqlite3_step(validStmt) == SQLITE_ROW ? sqlite3_column_int64(validStmt, 0) : 0
}

private func updateFlowState(_ db: OpaquePointer, flowId: Swift.Int64, state: Swift.String) {
    let sql: Swift.String = """
        UPDATE auth_flows SET state = ?1 WHERE id = ?2 AND state = 'pending';
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return
    }
    defer { sqlite3_finalize(validStmt) }

    _ = state.withCString { sqlite3_bind_text(validStmt, 1, $0, -1, sqliteTransient) }
    _ = sqlite3_bind_int64(validStmt, 2, flowId)
    _ = sqlite3_step(validStmt)
}

private func recordFailedPowAttempt(
    _ db: OpaquePointer,
    challengeId: Swift.Int64,
    flowId: Swift.Int64
) {
    let sql1: Swift.String = "UPDATE pow_challenges SET attempts = attempts + 1 WHERE id = ?1;"
    var s1: Optional<OpaquePointer> = nil
    if sqlite3_prepare_v2(db, sql1, -1, &s1, nil) == SQLITE_OK, let valid = s1 {
        _ = sqlite3_bind_int64(valid, 1, challengeId)
        _ = sqlite3_step(valid)
        sqlite3_finalize(valid)
    } else if let s1 {
        sqlite3_finalize(s1)
    }

    let sql2: Swift.String = "UPDATE auth_flows SET attempts = attempts + 1 WHERE id = ?1;"
    var s2: Optional<OpaquePointer> = nil
    if sqlite3_prepare_v2(db, sql2, -1, &s2, nil) == SQLITE_OK, let valid = s2 {
        _ = sqlite3_bind_int64(valid, 1, flowId)
        _ = sqlite3_step(valid)
        sqlite3_finalize(valid)
    } else if let s2 {
        sqlite3_finalize(s2)
    }
}

private func upsertSessionStepup(
    _ db: OpaquePointer,
    sessionId: Swift.Int64,
    serviceId: Swift.Int64,
    kind: Swift.String,
    ttlSeconds: Swift.Int64
) -> Swift.Bool {
    let sql: Swift.String = """
        INSERT INTO session_stepups (session_id, service_id, kind, satisfied_at, expires_at)
        VALUES (?1, ?2, ?3, unixepoch(), unixepoch() + ?4)
        ON CONFLICT(session_id, service_id, kind) DO UPDATE SET
            satisfied_at = excluded.satisfied_at,
            expires_at   = excluded.expires_at;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return false
    }
    defer { sqlite3_finalize(validStmt) }

    _ = sqlite3_bind_int64(validStmt, 1, sessionId)
    _ = sqlite3_bind_int64(validStmt, 2, serviceId)
    _ = kind.withCString { sqlite3_bind_text(validStmt, 3, $0, -1, sqliteTransient) }
    _ = sqlite3_bind_int64(validStmt, 4, ttlSeconds)
    return sqlite3_step(validStmt) == SQLITE_DONE
}

@c internal func api_auth_pow_get(r: Optional<UnsafeMutableRawPointer>) -> Result {
    guard let r else {
        return result.err("empty request pointer received")
    }
    let req = r.assumingMemoryBound(to: Request.self).pointee

    guard let ctx = req.Context else {
        return result.err("empty request context received")
    }

    guard let db = Database.conn else {
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_pow_get: database connection is nil")
    }

    if let ip = extractClientIp(ctx), let blockRef = queryActiveIpBlock(db, ip: ip) {
        sendBlockedReject(ctx, reference: blockRef)
        return result.ok_ptr(nil)
    }

    let rawHost = trimASCII(getHeader(ctx, "X-Forwarded-Host") ?? getHeader(ctx, "Host") ?? "")
    let cookieHeader = getHeader(ctx, "Cookie")
    guard let flowToken = AuthHelpers.parseCookie(cookieHeader, name: AuthCookieName.flow),
        !flowToken.isEmpty,
        let flowHash = AuthCrypto.sha256Raw(flowToken),
        let flow = queryPendingFlow(db, tokenHash: flowHash),
        flow.userStatus == "active",
        flow.serviceEnabled,
        hostMatches(rawHost, serviceHost: flow.serviceHost),
        flow.powRequired,
        !flow.powSatisfied
    else {
        sendGenericReject(ctx, status: 404, message: "no pending challenge")
        return result.ok_ptr(nil)
    }

    if let blockRef = queryActiveUserBlock(db, userId: flow.userId) {
        sendBlockedReject(ctx, reference: blockRef)
        return result.ok_ptr(nil)
    }

    guard let pow = queryPendingPowChallenge(db, flowId: flow.flowId) else {
        sendGenericReject(ctx, status: 404, message: "no pending challenge")
        return result.ok_ptr(nil)
    }

    let body =
        "{\"pow\":{\"algorithm\":\"\(AuthHelpers.escapeJSON(pow.algorithm))\",\"challenge\":\"\(AuthHelpers.escapeJSON(pow.challenge))\",\"difficulty\":\(pow.difficulty)}}"
    sendJSON(ctx, status: 200, body: body)
    return result.ok_ptr(nil)
}

@c internal func api_auth_pow_post(r: Optional<UnsafeMutableRawPointer>) -> Result {
    guard let r else {
        return result.err("empty request pointer received")
    }
    let req = r.assumingMemoryBound(to: Request.self).pointee

    guard let ctx = req.Context else {
        return result.err("empty request context received")
    }

    // 1. CSRF & Content-Type checks
    let contentType = getHeader(ctx, "Content-Type") ?? ""
    guard contentType.lowercased().hasPrefix("application/json") else {
        sendGenericReject(ctx, status: 415, message: "content type must be application/json")
        return result.ok_ptr(nil)
    }

    let rawHost = trimASCII(getHeader(ctx, "X-Forwarded-Host") ?? getHeader(ctx, "Host") ?? "")
    let origin = getHeader(ctx, "Origin")
    guard AuthHelpers.isValidOrigin(origin: origin, host: rawHost) else {
        sendGenericReject(ctx, status: 403, message: "invalid origin")
        return result.ok_ptr(nil)
    }

    // 2. Parse JSON body: { "flow"?: "...", "challenge": "...", "nonce": "5768" }
    guard let rawData = req.Body.data, req.Body.len > 0 else {
        sendGenericReject(ctx, status: 400, message: "missing request body")
        return result.ok_ptr(nil)
    }

    let ptr = UnsafeRawPointer(rawData).assumingMemoryBound(to: Swift.UInt8.self)
    let utf8Buffer = UnsafeBufferPointer(start: ptr, count: Swift.Int(req.Body.len))

    let parsed: JSONValue
    do {
        parsed = try JSON.parse(utf8: utf8Buffer)
    } catch {
        sendGenericReject(ctx, status: 400, message: "invalid JSON payload")
        return result.ok_ptr(nil)
    }

    guard case .object(let dict) = parsed,
        let chVal = dict["challenge"], case .string(let rawChallenge) = chVal,
        let nonceVal = dict["nonce"], case .string(let rawNonce) = nonceVal
    else {
        sendGenericReject(ctx, status: 400, message: "challenge and nonce are required")
        return result.ok_ptr(nil)
    }

    var bodyFlowOpt: Optional<Swift.String> = nil
    if let flowVal = dict["flow"] {
        if case .string(let s) = flowVal {
            let trimmed = trimASCII(s)
            if !trimmed.isEmpty {
                bodyFlowOpt = trimmed
            }
        } else if case .null = flowVal {
            bodyFlowOpt = nil
        } else {
            sendGenericReject(ctx, status: 400, message: "invalid flow field")
            return result.ok_ptr(nil)
        }
    }

    let cookieFlowOpt = AuthHelpers.parseCookie(getHeader(ctx, "Cookie"), name: AuthCookieName.flow)
        .flatMap { s -> Optional<Swift.String> in
            let t = trimASCII(s)
            return t.isEmpty ? nil : t
        }

    // Accept either cookie or body; require exact match if both are present
    let flowToken: Swift.String
    switch (cookieFlowOpt, bodyFlowOpt) {
    case (.some(let cFlow), .some(let bFlow)):
        guard AuthCrypto.constantTimeEqualStrings(cFlow, bFlow) else {
            sendGenericReject(ctx, status: 400, message: "flow mismatch")
            return result.ok_ptr(nil)
        }
        flowToken = cFlow
    case (.some(let cFlow), .none):
        flowToken = cFlow
    case (.none, .some(let bFlow)):
        flowToken = bFlow
    case (.none, .none):
        sendGenericReject(ctx, status: 401, message: "missing flow token")
        return result.ok_ptr(nil)
    }

    let challenge = trimASCII(rawChallenge)
    let nonce = trimASCII(rawNonce)
    guard !challenge.isEmpty, challenge.count <= 128,
        !nonce.isEmpty, nonce.count <= 32
    else {
        sendGenericReject(ctx, status: 400, message: "invalid challenge or nonce")
        return result.ok_ptr(nil)
    }

    guard let db = Database.conn else {
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_pow_post: database connection is nil")
    }

    let clientIp = extractClientIp(ctx)
    let userAgent = getHeader(ctx, "User-Agent")

    // 3. IP hard block check
    if let ip = clientIp, let blockRef = queryActiveIpBlock(db, ip: ip) {
        AuthHelpers.recordAuthEvent(
            db,
            kind: "blocked",
            ip: ip,
            userAgent: userAgent,
            detail: "ip_block:\(blockRef)"
        )
        sendBlockedReject(ctx, reference: blockRef)
        return result.ok_ptr(nil)
    }

    // 4. Resolve pending flow
    guard let flowHash = AuthCrypto.sha256Raw(flowToken),
        let flow = queryPendingFlow(db, tokenHash: flowHash),
        flow.userStatus == "active",
        flow.serviceEnabled,
        hostMatches(rawHost, serviceHost: flow.serviceHost),
        flow.powRequired,
        !flow.powSatisfied
    else {
        AuthHelpers.recordAuthEvent(
            db,
            kind: "pow_fail",
            ip: clientIp,
            userAgent: userAgent,
            detail: "invalid_or_expired_flow"
        )
        sendGenericReject(ctx, status: 400)
        return result.ok_ptr(nil)
    }

    // 5. User hard block check
    if let blockRef = queryActiveUserBlock(db, userId: flow.userId) {
        updateFlowState(db, flowId: flow.flowId, state: "blocked")
        AuthHelpers.recordAuthEvent(
            db,
            kind: "blocked",
            userId: flow.userId,
            flowId: flow.flowId,
            serviceId: flow.serviceId,
            ip: clientIp,
            userAgent: userAgent,
            detail: "user_block:\(blockRef)"
        )
        sendBlockedReject(ctx, reference: blockRef)
        return result.ok_ptr(nil)
    }

    // If this is a step-up flow, confirm the underlying SSO session is still valid
    if let existingSessionId = flow.sessionId,
        !querySessionActive(db, sessionId: existingSessionId, userId: flow.userId)
    {
        updateFlowState(db, flowId: flow.flowId, state: "failed")
        sendGenericReject(ctx, status: 401)
        return result.ok_ptr(nil)
    }

    // 6. Verify active challenge matches and isn't exhausted
    guard let pow = queryPendingPowChallenge(db, flowId: flow.flowId),
        AuthCrypto.constantTimeEqualStrings(pow.challenge, challenge)
    else {
        AuthHelpers.recordAuthEvent(
            db,
            kind: "pow_fail",
            userId: flow.userId,
            flowId: flow.flowId,
            serviceId: flow.serviceId,
            ip: clientIp,
            userAgent: userAgent,
            detail: "challenge_mismatch_or_expired"
        )
        sendGenericReject(ctx, status: 400)
        return result.ok_ptr(nil)
    }

    if pow.attempts >= PowLimits.maxChallengeAttempts {
        updateFlowState(db, flowId: flow.flowId, state: "failed")
        AuthHelpers.recordAuthEvent(
            db,
            kind: "pow_fail",
            userId: flow.userId,
            flowId: flow.flowId,
            serviceId: flow.serviceId,
            ip: clientIp,
            userAgent: userAgent,
            detail: "max_attempts_exceeded"
        )
        sendGenericReject(ctx, status: 429)
        return result.ok_ptr(nil)
    }

    guard AuthCrypto.verifyPow(challenge: pow.challenge, nonce: nonce, difficulty: pow.difficulty)
    else {
        recordFailedPowAttempt(db, challengeId: pow.id, flowId: flow.flowId)
        AuthHelpers.recordAuthEvent(
            db,
            kind: "pow_fail",
            userId: flow.userId,
            flowId: flow.flowId,
            serviceId: flow.serviceId,
            ip: clientIp,
            userAgent: userAgent,
            detail: "bad_nonce"
        )
        sendGenericReject(ctx, status: 400)
        return result.ok_ptr(nil)
    }

    // 7. Determine next step: OTP or Done
    let needsOtp = flow.otpRequired && !flow.otpSatisfied

    var sessionPolicy = AuthSessionPolicy.fallback
    var otpCodeOpt: Optional<Swift.String> = nil
    var otpCodeHashOpt: Optional<Array<Swift.UInt8>> = nil
    var newAuthTokenOpt: Optional<Swift.String> = nil
    var newAuthTokenHashOpt: Optional<Array<Swift.UInt8>> = nil

    if needsOtp {
        let recentOtps = countRecentOtpIssued(
            db,
            userId: flow.userId,
            windowSeconds: PowLimits.otpWindowSeconds
        )
        if recentOtps >= PowLimits.maxOtpPerWindow {
            sendGenericReject(ctx, status: 429, message: "too many OTP requests, try again later")
            return result.ok_ptr(nil)
        }
        guard let code = AuthCrypto.randomOtpCode(),
            let codeHash = AuthCrypto.sha256Raw(code)
        else {
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_pow_post: failed to generate OTP code")
        }
        otpCodeOpt = code
        otpCodeHashOpt = codeHash
    } else if flow.sessionId == nil {
        sessionPolicy = AuthHelpers.loadSessionPolicy(db)
        guard let tok = AuthCrypto.randomTokenHex(),
            let tokHash = AuthCrypto.sha256Raw(tok)
        else {
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_pow_post: failed to generate session token")
        }
        newAuthTokenOpt = tok
        newAuthTokenHashOpt = tokHash
    }

    // 8. Commit state transition atomically
    guard sqlite3_exec(db, "BEGIN IMMEDIATE;", nil, nil, nil) == SQLITE_OK else {
        let msg = AuthHelpers.sqliteErrorMessage(db)
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_pow_post: BEGIN failed: \(msg)")
    }

    // 8a. Atomically consume challenge (single-use guard)
    let solvePowSQL: Swift.String = """
        UPDATE pow_challenges
        SET solved_at = unixepoch(), nonce = ?1, attempts = attempts + 1
        WHERE id = ?2 AND solved_at IS NULL AND expires_at > unixepoch();
        """
    var solveStmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, solvePowSQL, -1, &solveStmt, nil) == SQLITE_OK,
        let validSolveStmt = solveStmt
    else {
        let msg = AuthHelpers.sqliteErrorMessage(db)
        if let solveStmt { sqlite3_finalize(solveStmt) }
        sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_pow_post: solve prepare failed: \(msg)")
    }
    _ = nonce.withCString { sqlite3_bind_text(validSolveStmt, 1, $0, -1, sqliteTransient) }
    _ = sqlite3_bind_int64(validSolveStmt, 2, pow.id)
    let solveRc = sqlite3_step(validSolveStmt)
    sqlite3_finalize(validSolveStmt)

    guard solveRc == SQLITE_DONE else {
        let msg = AuthHelpers.sqliteErrorMessage(db)
        sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_pow_post: solve update failed: \(msg)")
    }

    if sqlite3_changes(db) != 1 {
        sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
        sendGenericReject(ctx, status: 400)
        return result.ok_ptr(nil)
    }

    // 8b. Update auth_flows
    let updateFlowSQL: Swift.String =
        needsOtp
        ? "UPDATE auth_flows SET pow_satisfied_at = unixepoch() WHERE id = ?1 AND state = 'pending';"
        : "UPDATE auth_flows SET pow_satisfied_at = unixepoch(), state = 'complete', completed_at = unixepoch() WHERE id = ?1 AND state = 'pending';"

    var flowStmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, updateFlowSQL, -1, &flowStmt, nil) == SQLITE_OK,
        let validFlowStmt = flowStmt
    else {
        let msg = AuthHelpers.sqliteErrorMessage(db)
        if let flowStmt { sqlite3_finalize(flowStmt) }
        sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_pow_post: flow update prepare failed: \(msg)")
    }
    _ = sqlite3_bind_int64(validFlowStmt, 1, flow.flowId)
    let flowRc = sqlite3_step(validFlowStmt)
    sqlite3_finalize(validFlowStmt)

    guard flowRc == SQLITE_DONE, sqlite3_changes(db) == 1 else {
        sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
        sendGenericReject(ctx, status: 400)
        return result.ok_ptr(nil)
    }

    AuthHelpers.recordAuthEvent(
        db,
        kind: "pow_ok",
        userId: flow.userId,
        flowId: flow.flowId,
        serviceId: flow.serviceId,
        ip: clientIp,
        userAgent: userAgent,
        detail: flow.sessionId != nil ? "stepup" : nil
    )

    // 8c. Issue OTP or finalize session / step-up
    if needsOtp, let otpCodeHash = otpCodeHashOpt {
        let otpSQL: Swift.String = """
            INSERT INTO otp_challenges (flow_id, code_hash, expires_at)
            VALUES (?1, ?2, unixepoch() + ?3);
            """
        var otpStmt: Optional<OpaquePointer> = nil
        guard sqlite3_prepare_v2(db, otpSQL, -1, &otpStmt, nil) == SQLITE_OK,
            let validOtpStmt = otpStmt
        else {
            let msg = AuthHelpers.sqliteErrorMessage(db)
            if let otpStmt { sqlite3_finalize(otpStmt) }
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_pow_post: otp prepare failed: \(msg)")
        }
        _ = sqlite3_bind_int64(validOtpStmt, 1, flow.flowId)
        _ = AuthHelpers.bindBlob(validOtpStmt, 2, otpCodeHash)
        _ = sqlite3_bind_int64(validOtpStmt, 3, AuthTTL.otpSeconds)
        let otpRc = sqlite3_step(validOtpStmt)
        sqlite3_finalize(validOtpStmt)

        guard otpRc == SQLITE_DONE else {
            let msg = AuthHelpers.sqliteErrorMessage(db)
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_pow_post: otp insert failed: \(msg)")
        }

        AuthHelpers.recordAuthEvent(
            db,
            kind: "otp_issued",
            userId: flow.userId,
            flowId: flow.flowId,
            serviceId: flow.serviceId,
            ip: clientIp,
            userAgent: userAgent,
            detail: flow.sessionId != nil ? "stepup" : nil
        )
    } else {
        let targetSessionId: Swift.Int64
        if let existingSessionId = flow.sessionId {
            targetSessionId = existingSessionId
        } else if let newAuthTokenHash = newAuthTokenHashOpt {
            let sessSQL: Swift.String = """
                INSERT INTO sessions (token_hash, user_id, expires_at, ip, user_agent)
                VALUES (?1, ?2, unixepoch() + ?3, ?4, ?5)
                RETURNING id;
                """
            var sessStmt: Optional<OpaquePointer> = nil
            guard sqlite3_prepare_v2(db, sessSQL, -1, &sessStmt, nil) == SQLITE_OK,
                let validSessStmt = sessStmt
            else {
                let msg = AuthHelpers.sqliteErrorMessage(db)
                if let sessStmt { sqlite3_finalize(sessStmt) }
                sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
                sendGenericReject(ctx, status: 500, message: "internal server error")
                return result.err("api_auth_pow_post: session prepare failed: \(msg)")
            }
            _ = AuthHelpers.bindBlob(validSessStmt, 1, newAuthTokenHash)
            _ = sqlite3_bind_int64(validSessStmt, 2, flow.userId)
            _ = sqlite3_bind_int64(validSessStmt, 3, sessionPolicy.ttlSeconds)
            _ = AuthHelpers.bindOptionalText(validSessStmt, 4, clientIp)
            _ = AuthHelpers.bindOptionalText(validSessStmt, 5, userAgent)

            guard sqlite3_step(validSessStmt) == SQLITE_ROW else {
                let msg = AuthHelpers.sqliteErrorMessage(db)
                sqlite3_finalize(validSessStmt)
                sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
                sendGenericReject(ctx, status: 500, message: "internal server error")
                return result.err("api_auth_pow_post: session insert failed: \(msg)")
            }
            targetSessionId = sqlite3_column_int64(validSessStmt, 0)
            sqlite3_finalize(validSessStmt)

            let loginSQL: Swift.String =
                "UPDATE users SET last_login_at = unixepoch(), updated_at = unixepoch() WHERE id = ?1;"
            var loginStmt: Optional<OpaquePointer> = nil
            if sqlite3_prepare_v2(db, loginSQL, -1, &loginStmt, nil) == SQLITE_OK,
                let validLoginStmt = loginStmt
            {
                _ = sqlite3_bind_int64(validLoginStmt, 1, flow.userId)
                _ = sqlite3_step(validLoginStmt)
                sqlite3_finalize(validLoginStmt)
            } else if let loginStmt {
                sqlite3_finalize(loginStmt)
            }
        } else {
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_pow_post: missing session token")
        }

        // Record PoW satisfaction on the session so /_selfauth/api/validate allows the redirect immediately
        guard
            upsertSessionStepup(
                db,
                sessionId: targetSessionId,
                serviceId: flow.serviceId,
                kind: "pow",
                ttlSeconds: flow.stepupTtlSeconds
            )
        else {
            let msg = AuthHelpers.sqliteErrorMessage(db)
            sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            sendGenericReject(ctx, status: 500, message: "internal server error")
            return result.err("api_auth_pow_post: stepup upsert failed: \(msg)")
        }
    }

    guard sqlite3_exec(db, "COMMIT;", nil, nil, nil) == SQLITE_OK else {
        let msg = AuthHelpers.sqliteErrorMessage(db)
        sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
        sendGenericReject(ctx, status: 500, message: "internal server error")
        return result.err("api_auth_pow_post: COMMIT failed: \(msg)")
    }

    // 9. Emit cookies & AuthResponse
    if needsOtp, let code = otpCodeOpt {
        AuthHelpers.sendOtpEmail(to: flow.userEmail, code: code, serviceName: flow.serviceName)
        let body =
            "{\"status\":\"accept\",\"next\":\"otp\",\"otp\":{\"hint\":\"Check registered email for the OTP\"},\"flow\":\"\(AuthHelpers.escapeJSON(flowToken))\"}"
        sendJSON(ctx, status: 200, body: body)
    } else {
        let redirectUrl = buildRedirectUrl(ctx, serviceHost: flow.serviceHost, path: flow.returnUrl)
        Server.addHeader(ctx, "Set-Cookie", AuthHelpers.clearFlowCookie())
        if let newAuthToken = newAuthTokenOpt {
            Server.addHeader(
                ctx,
                "Set-Cookie",
                AuthHelpers.buildAuthCookie(
                    newAuthToken,
                    domain: cookieDomain(for: flow.serviceHost),
                    maxAge: sessionPolicy.cookieMaxAgeSeconds
                )
            )
        }
        let body =
            "{\"status\":\"accept\",\"next\":\"done\",\"redirect\":\"\(AuthHelpers.escapeJSON(redirectUrl))\"}"
        sendJSON(ctx, status: 200, body: body)
    }

    return result.ok_ptr(nil)
}
