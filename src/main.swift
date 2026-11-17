import Cutil
import Dispatch
import Foundation
import Server

// Replace NSLock and pthread_mutex with GCD for NS-free synchronization
private let stateQueue = DispatchQueue(label: "dev.jelius.selfauth.state")
private var dataStore: [Swift.String] = []

func handleRequest(
    req: OpaquePointer?, method: String, path: String, body: String
) {
    guard let req = req else { return }

    // Use Foundation Data for path decoding
    let pathStr: Swift.String
    if let dataPtr = path.data, path.len > 0 {
        let pathData = Data(bytes: dataPtr, count: path.len)
        pathStr = Swift.String(data: pathData, encoding: .utf8) ?? ""
    } else {
        pathStr = ""
    }

    guard pathStr == "/" else {
        server_send_text(req, 404, "Not Found\n")
        return
    }

    // Decode method using Foundation Data
    let methodStr: Swift.String
    if let methodPtr = method.data, method.len > 0 {
        let methodData = Data(bytes: methodPtr, count: method.len)
        methodStr = Swift.String(data: methodData, encoding: .utf8) ?? ""
    } else {
        methodStr = ""
    }

    let isGet = methodStr == "GET"
    let isPost = methodStr == "POST"

    if isGet {
        // Synchronous read using GCD
        let responseBody = stateQueue.sync {
            return "[\(dataStore.joined(separator: ", "))]\n"
        }

        responseBody.withCString { ptr in
            server_send_json(req, 200, ptr, responseBody.utf8.count)
        }
        return
    }

    if isPost {
        guard let rawData = body.data, body.len > 0 else {
            server_send_text(req, 400, "Missing Body\n")
            return
        }

        // Use Foundation Data for body decoding
        let bodyData = Data(bytes: rawData, count: body.len)
        let bodyStr = Swift.String(data: bodyData, encoding: .utf8) ?? ""

        // Synchronous write using GCD
        stateQueue.sync {
            dataStore.append("\"\(bodyStr)\"")
        }

        server_send_text(req, 201, "Stored successfully!\n")
        return
    }

    server_send_text(req, 405, "Method Not Allowed\n")
}

@_cdecl("main")
func main() -> Int {
    print("facil.io Foundation Server listening on http://localhost:8080/")
    server_start("8080", handleRequest)
    return 0
}
