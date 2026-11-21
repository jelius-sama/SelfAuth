import Cutil
import Shim
import Web
import Handler

private func getIndexHTML(r: Optional<UnsafeMutableRawPointer>) -> Result {
    guard let req = r?.assumingMemoryBound(to: Request.self).pointee,
        let ctx = req.Context
    else {
        return result.err("empty request pointer received")
    }

    Server.html(ctx, 200, Web.IndexHTML)
    return result.ok_ptr(nil)
}

let WebHandler = WebHandlerNamespace(
    home: getIndexHTML,
    error: getIndexHTML,
    blocked: getIndexHTML,
)
