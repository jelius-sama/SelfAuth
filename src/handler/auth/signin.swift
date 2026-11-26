import Cutil
import Foundation
import Shim

private struct signInRequest: Decodable {
    var ident: Swift.UInt8
    var email: Swift.String
    var password: Swift.String
}

// TODO: cJSON integration
@available(
    *, unavailable, message: "Only exposed for C ABI linkage, use `AuthHandler.signIn` instead"
)
@c internal func signIn(r: Optional<UnsafeMutableRawPointer>) -> Result {
    guard let req = r?.assumingMemoryBound(to: Request.self).pointee,
        let ctx = req.Context
    else {
        return result.err("empty request pointer received")
    }
    guard let rawData = req.Body.data, req.Body.len > 0 else {
        Server.text(ctx, 400, "Missing Body\n")
        return result.ok_ptr(nil)
    }

    let data = Data(bytes: rawData, count: Int(req.Body.len))

    do {
        let request = try JSONDecoder().decode(signInRequest.self, from: data)
        print("Ident: \(request.ident)\nEmail: \(request.email)\nPassword: \(request.password)")
    } catch {
        Server.text(ctx, 400, "Invalid JSON\n")
        return result.ok_ptr(nil)
    }
    Server.text(ctx, 501, "Not Implemented\n")
    return result.err("TODO: implement sign in handler API")
}
