import Handler

@_silgen_name("signIn")
func signIn(_ r: Optional<UnsafeMutableRawPointer>) -> Result

@_silgen_name("verifyOtp")
func verifyOtp(_ r: Optional<UnsafeMutableRawPointer>) -> Result

@_silgen_name("verifyPow")
func verifyPow(_ r: Optional<UnsafeMutableRawPointer>) -> Result

let AuthHandler = AuthHandlerNamespace(
    signIn: signIn,
    verifyOtp: verifyOtp,
    verifyPow: verifyPow,
)
