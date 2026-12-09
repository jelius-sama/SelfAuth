/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

protocol UtilNamespace {
    static func ensureDirectoryExists(_ dirPath: Swift.String)
    static func resolveWorkingDirectory() -> Swift.String
}

enum Util: UtilNamespace {}
