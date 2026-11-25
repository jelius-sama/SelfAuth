import Cutil

@available(
    *, unavailable, message: "Only exposed for C ABI linkage, use `AuthHandler.verifyOtp` instead"
)
@c internal func verifyOtp(r: Optional<UnsafeMutableRawPointer>) -> Result {
    return result.err("TODO: implement sign in handler API")
}
