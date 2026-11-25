import Cutil

@available(
    *, unavailable, message: "Only exposed for C ABI linkage, use `AuthHandler.signIn` instead"
)
@c internal func signIn(r: UnsafeMutableRawPointer?) -> Result {
    return result.err("TODO: implement sign in handler API")
}
