/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import Cutil
import Shim
import Handler
import SQLite
import EmbeddedGlibc
import Util

private func handleRequest(req: Optional<OpaquePointer>, method: String, path: String, body: String)
{
    var routingResult = Route(req: req, method: method, path: path, body: body)
    if result.is_err(&routingResult) {
        logError("[REQ] \(String.into(routingResult.error))")
        string.destroy(&routingResult.error)
    }
    result.destroy(&routingResult)
}

private func registerScheduledTasks() {
    let twelveHoursMs: Swift.UInt64 = 12 * 60 * 60 * 1000
    Server.periodicSchedular(twelveHoursMs) {
        var cleanupRes = Handler.auth.cleanup()
        if result.is_err(&cleanupRes) {
            logError("\(String.into(cleanupRes.error))")
            string.destroy(&cleanupRes.error)
        }
        result.destroy(&cleanupRes)
    }
}

@c public func main() -> Int {
    Logger.shared.setLevel(.debug)

    let logDir = "/logs"
    let logFile = "/SelfAuth.log"
    let dataDirCount = strlen(SelfAuth.dataDir)
    let logDirCount = logDir.utf8.count
    let logFileCount = logFile.utf8.count
    let logTotalCount = dataDirCount + logDirCount + logFileCount + 1  // +1 for '\0'
    var logPathBuf = InlineArray<128, CChar>(repeating: 0)

    guard logTotalCount <= logPathBuf.count else {
        fatalError("Log path exceeds 128-byte stack buffer")
    }

    var logSpan = logPathBuf.mutableSpan

    logSpan.withUnsafeMutableBufferPointer { buffer in
        guard let base = buffer.baseAddress else {
            fatalError("nil pointer referencing log path buffer")
        }

        // Build "<dataDir>/logs\0" in the stack buffer
        memcpy(base, SelfAuth.dataDir, dataDirCount)
        memcpy(base + dataDirCount, logDir, logDirCount + 1)  // Includes '\0'
        Util.ensureDirectoryExists(Swift.String(cString: base))  // creates the directory

        // Overwrite the '\0' after "/logs" with "/SelfAuth.log\0"
        memcpy(base + dataDirCount + logDirCount, logFile, logFileCount + 1)
    }

    let _ = consume logSpan

    let fileHandle = logPathBuf.span.withUnsafeBufferPointer { buffer in
        guard let base = buffer.baseAddress else {
            fatalError("nil pointer referencing log path")
        }
        let logPath = Swift.String(cString: base)
        guard
            let handle = Logger.shared.addFile(
                path: logPath,
                level: .info,
                config: FileLogConfig(maxFileSize: 5 * 1024 * 1024)
            )
        else {
            fatalError("Could not open \(logPath)")
        }
        return handle
    }

    logOk(
        "SelfAuth version \(SelfAuth.version.major).\(SelfAuth.version.minor).\(SelfAuth.version.patch) \(SelfAuth.build == Release ? "release" : "debug") build"
    )

    Database.open()
    Database.applyMigrations()
    registerScheduledTasks()

    Handler.initialize()
    Server.start("0.0.0.0", 6000, handleRequest)

    logInfo("Cleaning up server state, opened connections, etc...")
    destroyRouteRegistry()
    Database.close()

    Logger.shared.removeCallback(fileHandle)
    Logger.shared.shutdown()

    return 0
}
