/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

import Cutil

@available(
    *, unavailable, message: "Only exposed for C ABI linkage, use `AuthHandler.verifyPow` instead"
)
@c internal func verifyPow(r: Optional<UnsafeMutableRawPointer>) -> Result {
    return result.err("TODO: implement sign in handler API")
}
