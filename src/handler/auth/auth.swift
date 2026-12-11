/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import Handler
import Cutil
import SQLite
import Shim
import Util

let sqliteTransient = unsafeBitCast(-1, to: sqlite3_destructor_type.self)

enum AuthCookieName {
    static let flow: Swift.String = "selfauth_flow"
    static let auth: Swift.String = "selfauth_auth"
}

enum AuthTTL {
    static let flowSeconds: Swift.Int64 = 10 * 60  // 10 minutes
    static let powSeconds: Swift.Int64 = 5 * 60  // 5 minutes
    static let otpSeconds: Swift.Int64 = 5 * 60  // 5 minutes
    static let sessionSeconds: Swift.Int64 = 7 * 24 * 3600  // 7 days
}

internal struct AuthSessionPolicy {
    static let browserMaxCookieAgeSeconds: Swift.Int64 = 400 * 86_400

    var ttlSeconds: Swift.Int64
    var maxLifetimeSeconds: Optional<Swift.Int64>
    var slidingEnabled: Swift.Bool
    var renewThresholdSeconds: Swift.Int64

    static let fallback = AuthSessionPolicy(
        ttlSeconds: AuthTTL.sessionSeconds,
        maxLifetimeSeconds: 30 * 86_400,
        slidingEnabled: true,
        renewThresholdSeconds: 3600
    )

    var cookieMaxAgeSeconds: Swift.Int64 {
        let raw: Swift.Int64
        if !slidingEnabled {
            raw = ttlSeconds
        } else if let maxLife = maxLifetimeSeconds {
            raw = maxLife
        } else {
            raw = Self.browserMaxCookieAgeSeconds
        }
        return raw < Self.browserMaxCookieAgeSeconds ? raw : Self.browserMaxCookieAgeSeconds
    }
}

private func updateSessionExpiry(
    _ db: OpaquePointer,
    sessionId: Swift.Int64,
    newExpiresAt: Swift.Int64
) {
    let sql: Swift.String = """
        UPDATE sessions
        SET expires_at = ?2, last_seen_at = unixepoch()
        WHERE id = ?1 AND revoked_at IS NULL AND expires_at > unixepoch();
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return
    }
    defer { sqlite3_finalize(validStmt) }

    _ = sqlite3_bind_int64(validStmt, 1, sessionId)
    _ = sqlite3_bind_int64(validStmt, 2, newExpiresAt)
    _ = sqlite3_step(validStmt)
}

private func touchSessionLastSeen(_ db: OpaquePointer, sessionId: Swift.Int64) {
    let sql: Swift.String = """
        UPDATE sessions
        SET last_seen_at = unixepoch()
        WHERE id = ?1 AND revoked_at IS NULL;
        """
    var stmt: Optional<OpaquePointer> = nil
    guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
        if let stmt { sqlite3_finalize(stmt) }
        return
    }
    defer { sqlite3_finalize(validStmt) }

    _ = sqlite3_bind_int64(validStmt, 1, sessionId)
    _ = sqlite3_step(validStmt)
}

enum AuthCrypto {
    private static let hexChars: Array<Swift.UInt8> = Array("0123456789abcdef".utf8)

    static func toHex(_ bytes: Array<Swift.UInt8>) -> Swift.String {
        var out: Array<Swift.UInt8> = Array.init()
        out.reserveCapacity(bytes.count * 2)
        for b in bytes {
            out.append(hexChars[Swift.Int(b >> 4)])
            out.append(hexChars[Swift.Int(b & 0x0F)])
        }
        return Swift.String(decoding: out, as: UTF8.self)
    }

    static func randomBytes(_ count: Swift.Int) -> Optional<Array<Swift.UInt8>> {
        var buf = Array<Swift.UInt8>(repeating: 0, count: count)
        let ok = buf.withUnsafeMutableBufferPointer { ptr in
            Util.checksum.randomBytes(ptr.baseAddress, count)
        }
        return ok == 1 ? buf : nil
    }

    /// 256-bit cryptographically random token encoded as 64 lowercase hex chars.
    static func randomTokenHex(byteCount: Swift.Int = 32) -> Optional<Swift.String> {
        guard let bytes = randomBytes(byteCount) else {
            return nil
        }
        return toHex(bytes)
    }

    /// 6-digit zero-padded numeric OTP using unbiased rejection sampling over RAND_bytes.
    static func randomOtpCode() -> Optional<Swift.String> {
        // Rejection threshold: largest multiple of 1_000_000 below 2^32 (4_294_000_000)
        let limit: Swift.UInt32 = 4_294_000_000
        while true {
            guard let bytes = randomBytes(4) else {
                return nil
            }
            let val: Swift.UInt32 =
                (Swift.UInt32(bytes[0]) << 24)
                | (Swift.UInt32(bytes[1]) << 16)
                | (Swift.UInt32(bytes[2]) << 8)
                | Swift.UInt32(bytes[3])
            if val < limit {
                let code = val % 1_000_000
                var s = Swift.String(code)
                while s.count < 6 {
                    s = "0" + s
                }
                return s
            }
        }
    }

    static func sha256Raw(_ bytes: Array<Swift.UInt8>) -> Optional<Array<Swift.UInt8>> {
        var digest = Array<Swift.UInt8>(repeating: 0, count: 32)
        let ok = bytes.withUnsafeBufferPointer { inPtr in
            digest.withUnsafeMutableBufferPointer { outPtr in
                Util.checksum.sha256Raw(inPtr.baseAddress, inPtr.count, outPtr.baseAddress)
            }
        }
        return ok == 1 ? digest : nil
    }

    static func sha256Raw(_ s: Swift.String) -> Optional<Array<Swift.UInt8>> {
        return sha256Raw(Array(s.utf8))
    }

    static func sha256Hex(_ s: Swift.String) -> Optional<Swift.String> {
        guard let raw = sha256Raw(s) else {
            return nil
        }
        return toHex(raw)
    }

    static func constantTimeEqual(_ a: Array<Swift.UInt8>, _ b: Array<Swift.UInt8>) -> Swift.Bool {
        guard a.count == b.count else {
            return false
        }
        if a.isEmpty {
            return true
        }
        return a.withUnsafeBufferPointer { pa in
            b.withUnsafeBufferPointer { pb in
                Util.checksum.consttimeEqual(pa.baseAddress, pb.baseAddress, pa.count) == 1
            }
        }
    }

    static func constantTimeEqualStrings(_ a: Swift.String, _ b: Swift.String) -> Swift.Bool {
        return constantTimeEqual(Array(a.utf8), Array(b.utf8))
    }

    /// Formats a salted SHA-256 password string: "$sha256$<32-hex-salt>$<64-hex-digest>".
    static func hashPassword(_ password: Swift.String) -> Optional<Swift.String> {
        guard let salt = randomTokenHex(byteCount: 16),
            let digest = sha256Hex(salt + ":" + password)
        else {
            return nil
        }
        return "$sha256$\(salt)$\(digest)"
    }

    /// Verifies "$sha256$<salt>$<digest>" or a bare 64-char hex sha256(password) in constant time.
    static func verifyPassword(_ password: Swift.String, storedHash: Swift.String) -> Swift.Bool {
        if storedHash.hasPrefix("$sha256$") {
            let parts = storedHash.split(separator: "$", omittingEmptySubsequences: true)
            guard parts.count == 3, parts[0] == "sha256" else {
                return false
            }
            let salt = Swift.String(parts[1])
            let expectedHex = Swift.String(parts[2])
            guard let actualHex = sha256Hex(salt + ":" + password) else {
                return false
            }
            return constantTimeEqualStrings(actualHex, expectedHex)
        }

        if storedHash.count == 64 {
            guard let actualHex = sha256Hex(password) else {
                return false
            }
            return constantTimeEqualStrings(actualHex, storedHash.lowercased())
        }

        return false
    }

    /// Verifies SHA-256("<challenge>:<nonce>") has at least `difficulty` leading zero bits.
    static func verifyPow(
        challenge: Swift.String,
        nonce: Swift.String,
        difficulty: Swift.Int
    ) -> Swift.Bool {
        guard difficulty >= 0 && difficulty <= 40, !nonce.isEmpty else {
            return false
        }
        for b in nonce.utf8 {
            if b < 0x30 || b > 0x39 {
                return false
            }
        }
        guard let digest = sha256Raw("\(challenge):\(nonce)") else {
            return false
        }
        if difficulty == 0 {
            return true
        }

        var zeroBits: Swift.Int = 0
        for byte in digest {
            if byte == 0 {
                zeroBits += 8
            } else {
                zeroBits += byte.leadingZeroBitCount
                break
            }
            if zeroBits >= difficulty {
                return true
            }
        }
        return zeroBits >= difficulty
    }
}

enum AuthHelpers {
    static func sqliteErrorMessage(_ db: OpaquePointer) -> Swift.String {
        if let errPtr = sqlite3_errmsg(db) {
            return Swift.String(cString: errPtr)
        }
        return "unknown sqlite error"
    }

    static func escapeJSON(_ s: Swift.String) -> Swift.String {
        var out: Swift.String = ""
        out.reserveCapacity(s.utf8.count)
        for scalar in s.unicodeScalars {
            switch scalar.value {
            case 0x22: out.append("\\\"")
            case 0x5C: out.append("\\\\")
            case 0x08: out.append("\\b")
            case 0x0C: out.append("\\f")
            case 0x0A: out.append("\\n")
            case 0x0D: out.append("\\r")
            case 0x09: out.append("\\t")
            case 0x00..<0x20:
                let hex = Swift.String(scalar.value, radix: 16, uppercase: false)
                out.append(hex.count == 1 ? "\\u000\(hex)" : "\\u00\(hex)")
            default:
                out.unicodeScalars.append(scalar)
            }
        }
        return out
    }

    /// Extracts a named cookie from a raw Cookie header ("a=1; selfauth_flow=abc").
    static func parseCookie(_ cookieHeader: Optional<Swift.String>, name: Swift.String)
        -> Optional<Swift.String>
    {
        guard let header = cookieHeader, !header.isEmpty else {
            return nil
        }
        for part in header.split(separator: ";") {
            var trimmed = part
            while trimmed.first == " " || trimmed.first == "\t" {
                trimmed = trimmed.dropFirst()
            }
            guard let eqIdx = trimmed.firstIndex(of: "=") else {
                continue
            }
            let k = trimmed[..<eqIdx]
            if k == name {
                var val = trimmed[trimmed.index(after: eqIdx)...]
                while val.last == " " || val.last == "\t" {
                    val = val.dropLast()
                }
                return Swift.String(val)
            }
        }
        return nil
    }

    static func buildFlowCookie(_ token: Swift.String, maxAge: Swift.Int64 = AuthTTL.flowSeconds)
        -> Swift.String
    {
        return
            "\(AuthCookieName.flow)=\(token); Path=/; Max-Age=\(maxAge); HttpOnly; Secure; SameSite=Lax"
    }

    static func clearFlowCookie() -> Swift.String {
        return "\(AuthCookieName.flow)=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
    }

    static func clearAuthCookie(domain: Swift.String = ".jelius.dev") -> Swift.String {
        if domain.isEmpty || domain == "localhost" {
            return "\(AuthCookieName.auth)=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
        }
        return
            "\(AuthCookieName.auth)=; Domain=\(domain); Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
    }

    /// Ensures a post-login redirect path is a safe relative URI ("/...") and not protocol-relative ("//...").
    static func sanitizeReturnPath(_ raw: Optional<Swift.String>) -> Swift.String {
        guard let raw, !raw.isEmpty else {
            return "/"
        }
        guard raw.hasPrefix("/"), !raw.hasPrefix("//"), !raw.hasPrefix("/\\") else {
            return "/"
        }
        for scalar in raw.unicodeScalars {
            if scalar.value < 0x20 || scalar.value == 0x7F {
                return "/"
            }
        }
        return raw
    }

    /// Checks Origin header against Host on state-changing POST endpoints.
    static func isValidOrigin(origin: Optional<Swift.String>, host: Optional<Swift.String>)
        -> Swift.Bool
    {
        guard let host, !host.isEmpty else {
            return false
        }
        // Same-origin browser POSTs include Origin; if absent, reject unless curl/non-browser policy allows it.
        guard let origin, !origin.isEmpty else {
            return false
        }
        let expectedHttps = "https://\(host.lowercased())"
        let expectedHttp = "http://\(host.lowercased())"
        let lowerOrigin = origin.lowercased()
        return lowerOrigin == expectedHttps || lowerOrigin == expectedHttp
    }

    static func bindBlob(_ stmt: OpaquePointer, _ index: Swift.Int32, _ bytes: Array<Swift.UInt8>)
        -> Swift.Int32
    {
        return bytes.withUnsafeBufferPointer { ptr in
            sqlite3_bind_blob(stmt, index, ptr.baseAddress, Swift.Int32(ptr.count), sqliteTransient)
        }
    }

    static func bindOptionalText(
        _ stmt: OpaquePointer,
        _ index: Swift.Int32,
        _ value: Optional<Swift.String>
    ) -> Swift.Int32 {
        if let v = value, !v.isEmpty {
            return v.withCString { ptr in
                sqlite3_bind_text(stmt, index, ptr, -1, sqliteTransient)
            }
        }
        return sqlite3_bind_null(stmt, index)
    }

    static func bindOptionalInt64(
        _ stmt: OpaquePointer,
        _ index: Swift.Int32,
        _ value: Optional<Swift.Int64>
    ) -> Swift.Int32 {
        if let v = value {
            return sqlite3_bind_int64(stmt, index, v)
        }
        return sqlite3_bind_null(stmt, index)
    }

    static func recordAuthEvent(
        _ db: OpaquePointer,
        kind: Swift.String,
        userId: Optional<Swift.Int64> = nil,
        flowId: Optional<Swift.Int64> = nil,
        serviceId: Optional<Swift.Int64> = nil,
        usernameTried: Optional<Swift.String> = nil,
        ip: Optional<Swift.String> = nil,
        userAgent: Optional<Swift.String> = nil,
        detail: Optional<Swift.String> = nil
    ) {
        let sql: Swift.String = """
            INSERT INTO auth_events (kind, user_id, flow_id, service_id, username_tried, ip, user_agent, detail)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);
            """
        var stmt: Optional<OpaquePointer> = nil
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK, let validStmt = stmt else {
            if let stmt { sqlite3_finalize(stmt) }
            return
        }
        defer { sqlite3_finalize(validStmt) }

        _ = kind.withCString { sqlite3_bind_text(validStmt, 1, $0, -1, sqliteTransient) }
        _ = bindOptionalInt64(validStmt, 2, userId)
        _ = bindOptionalInt64(validStmt, 3, flowId)
        _ = bindOptionalInt64(validStmt, 4, serviceId)
        _ = bindOptionalText(validStmt, 5, usernameTried)
        _ = bindOptionalText(validStmt, 6, ip)
        _ = bindOptionalText(validStmt, 7, userAgent)
        _ = bindOptionalText(validStmt, 8, detail)

        _ = sqlite3_step(validStmt)
    }

    private static func gimmeThatBoDY(_ code: Swift.String, _ service: Swift.String) -> Swift.String
    {
        return """
            <!doctype html>
            <html lang='en'>
            <head>
            <meta charset='utf-8'>
            <meta name='viewport' content='width=device-width, initial-scale=1'>
            <meta name='color-scheme' content='dark'>
            <meta name='supported-color-schemes' content='dark'>
            <title>Your SelfAuth code</title>
            </head>
            <body style='margin:0;padding:0;background-color:#11111b;'>
            <div style='display:none;max-height:0;overflow:hidden;opacity:0;color:#11111b;'>Your one-time code for \(service). It expires in 5 minutes.</div>
            <table role='presentation' width='100%' cellpadding='0' cellspacing='0' border='0' bgcolor='#11111b' style='background-color:#11111b;'>
            <tr>
            <td align='center' style='padding:32px 16px;'>

            <table role='presentation' width='480' cellpadding='0' cellspacing='0' border='0' bgcolor='#1e1e2e' style='width:100%;max-width:480px;background-color:#1e1e2e;border:1px solid #313244;border-top:3px solid #cba6f7;border-radius:16px;'>
            <tr>
            <td style='padding:32px 32px 8px 32px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;font-weight:600;color:#a6adc8;'>
            <span style='color:#cba6f7;'>&#9679;</span>&nbsp; SelfAuth
            </td>
            </tr>
            <tr>
            <td style='padding:16px 32px 0 32px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:24px;line-height:1.25;font-weight:700;color:#cdd6f4;'>
            Your sign-in code
            </td>
            </tr>
            <tr>
            <td style='padding:8px 32px 0 32px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:15px;line-height:1.55;color:#bac2de;'>
            Enter this code to finish signing in to <strong style='color:#cdd6f4;'>\(service)</strong>.
            </td>
            </tr>

            <tr>
            <td align='center' style='padding:24px 32px;'>
            <table role='presentation' width='100%' cellpadding='0' cellspacing='0' border='0' bgcolor='#181825' style='width:100%;background-color:#181825;border:1px solid #45475a;border-radius:12px;'>
            <tr>
            <td align='center' style='padding:20px 8px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:36px;line-height:1;font-weight:700;letter-spacing:10px;color:#cba6f7;'>
            \(code)
            </td>
            </tr>
            </table>
            </td>
            </tr>

            <tr>
            <td style='padding:0 32px 8px 32px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:14px;line-height:1.55;color:#a6adc8;'>
            This code expires in <strong style='color:#cdd6f4;'>5 minutes</strong>. Never share it with anyone.
            </td>
            </tr>
            <tr>
            <td style='padding:16px 32px 32px 32px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:14px;line-height:1.55;color:#a6adc8;border-top:0;'>
            Didn't try to sign in? You can safely ignore this email. Without the code, no one can get in.
            </td>
            </tr>
            </table>

            <table role='presentation' width='480' cellpadding='0' cellspacing='0' border='0' style='width:100%;max-width:480px;'>
            <tr>
            <td align='center' style='padding:16px 0 0 0;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;color:#7f849c;'>
            jelius.dev
            </td>
            </tr>
            </table>

            </td>
            </tr>
            </table>
            </body>
            </html>
            """
    }

    /// Email OTP sender — dispatches libmailer onto facil.io's async worker queue.
    static func sendOtpEmail(
        to email: Swift.String, code: Swift.String, serviceName: Swift.String
    ) {
        let job = OtpEmailJob(
            email: email,
            subject: "Your one-time code for \(serviceName)",
            body: gimmeThatBoDY(code, serviceName)
        )
        let ptr = Unmanaged.passRetained(job).toOpaque()
        Server.enqueueAsync(sendOtpEmailWorker, ptr, nil)
    }

    static func loadSessionPolicy(_ db: OpaquePointer) -> AuthSessionPolicy {
        let sql: Swift.String = """
            SELECT session_ttl_seconds,
                   session_max_lifetime_seconds,
                   session_sliding_enabled,
                   session_renew_threshold_seconds
            FROM auth_config
            WHERE id = 1
            LIMIT 1;
            """
        var stmt: Optional<OpaquePointer> = nil
        guard sqlite3_prepare_v2(db, sql, -1, &stmt, nil) == SQLITE_OK,
            let validStmt = stmt
        else {
            if let stmt { sqlite3_finalize(stmt) }
            return .fallback
        }
        defer { sqlite3_finalize(validStmt) }

        guard sqlite3_step(validStmt) == SQLITE_ROW else {
            return .fallback
        }

        let ttl = sqlite3_column_int64(validStmt, 0)
        let maxLifetime: Optional<Swift.Int64> =
            sqlite3_column_type(validStmt, 1) == SQLITE_NULL
            ? nil : sqlite3_column_int64(validStmt, 1)
        let sliding = sqlite3_column_int(validStmt, 2) != 0
        let threshold = sqlite3_column_int64(validStmt, 3)

        return AuthSessionPolicy(
            ttlSeconds: ttl,
            maxLifetimeSeconds: maxLifetime,
            slidingEnabled: sliding,
            renewThresholdSeconds: threshold
        )
    }

    static func buildAuthCookie(
        _ token: Swift.String,
        domain: Swift.String,
        maxAge: Swift.Int64
    ) -> Swift.String {
        var cookie =
            "\(AuthCookieName.auth)=\(token); Path=/; Max-Age=\(maxAge); HttpOnly; Secure; SameSite=Lax"
        if !domain.isEmpty {
            cookie += "; Domain=\(domain)"
        }
        return cookie
    }

    /// Enforces absolute max lifetime and performs throttled sliding renewal.
    /// Returns `false` if the session has exceeded `session_max_lifetime_seconds`.
    static func evaluateAndSlideSession(
        _ db: OpaquePointer,
        sessionId: Swift.Int64,
        createdAt: Swift.Int64,
        expiresAt: Swift.Int64,
        lastSeenAt: Swift.Int64,
        now: Swift.Int64
    ) -> Swift.Bool {
        let policy = loadSessionPolicy(db)

        if let maxLife = policy.maxLifetimeSeconds, now >= createdAt + maxLife {
            return false
        }

        var renewed = false
        if policy.slidingEnabled {
            let slidingTarget = now + policy.ttlSeconds
            let cappedTarget: Swift.Int64
            if let maxLife = policy.maxLifetimeSeconds {
                let hardCap = createdAt + maxLife
                cappedTarget = slidingTarget < hardCap ? slidingTarget : hardCap
            } else {
                cappedTarget = slidingTarget
            }

            if cappedTarget - expiresAt >= policy.renewThresholdSeconds {
                updateSessionExpiry(db, sessionId: sessionId, newExpiresAt: cappedTarget)
                renewed = true
            }
        }

        if !renewed && (now - lastSeenAt) >= 300 {
            touchSessionLastSeen(db, sessionId: sessionId)
        }

        return true
    }
}

private final class OtpEmailJob {
    let email: Swift.String
    let subject: Swift.String
    let body: Swift.String

    init(email: Swift.String, subject: Swift.String, body: Swift.String) {
        self.email = email
        self.subject = subject
        self.body = body
    }
}

private func sendOtpEmailWorker(
    _ udata1: Optional<UnsafeMutableRawPointer>,
    _ udata2: Optional<UnsafeMutableRawPointer>
) {
    guard let ptr = udata1 else {
        return
    }
    let job = Unmanaged<OtpEmailJob>.fromOpaque(ptr).takeRetainedValue()

    var sendResult = Util.sendMail(job.email, job.subject, job.body)
    defer { result.destroy(&sendResult) }

    if !sendResult.is_ok && sendResult.value.ptr != nil {
        logError(
            Swift.String(cString: sendResult.value.ptr.assumingMemoryBound(to: CChar.self))
        )
        free(sendResult.value.ptr)
    }
}

let AuthHandler = AuthHandlerNamespace(
    validateClient: api_auth_validate,
    signIn: api_auth_sign_in,
    verifyOtp: api_auth_otp,
    getPoWChallenge: api_auth_pow_get,
    validatePoWChallenge: api_auth_pow_post,
    logout: api_auth_logout,
    cleanup: cleanup_expired_auth_state,
)
