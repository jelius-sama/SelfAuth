import Cutil

@available(
    *, unavailable, message: "Only exposed for C ABI linkage, use `AuthHandler.verifyPow` instead"
)
@c internal func verifyPow(r: Optional<UnsafeMutableRawPointer>) -> Result {
    return result.err("TODO: implement sign in handler API")
}
