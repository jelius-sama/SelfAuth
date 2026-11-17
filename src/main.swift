import Cutil
import Glibc
import Server

private var stateLock = pthread_mutex_t()
private var dataStore: [Swift.String] = []

func handleRequest(
    req: OpaquePointer?, method: String, path: String, body: String
) {
    guard let req = req else { return }

    let pathStr: Swift.String
    if let data = path.data, path.len > 0 {
        let ptr = UnsafeRawPointer(data).bindMemory(to: UInt8.self, capacity: path.len)
        let buffer = UnsafeBufferPointer(start: ptr, count: path.len)
        pathStr = Swift.String(decoding: buffer, as: UTF8.self)
    } else {
        pathStr = ""
    }

    guard pathStr == "/" else {
        server_send_text(req, 404, "Not Found\n")
        return
    }

    let isGet = method.len == 3 && memcmp(method.data, "GET", 3) == 0
    let isPost = method.len == 4 && memcmp(method.data, "POST", 4) == 0

    if isGet {
        pthread_mutex_lock(&stateLock)
        // Properly wrap each stored string in JSON quotes
        let responseBody = "[\(dataStore.joined(separator: ", "))]\n"
        pthread_mutex_unlock(&stateLock)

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

        let bodyPtr = UnsafeRawPointer(rawData).bindMemory(to: UInt8.self, capacity: body.len)
        let bodyBuffer = UnsafeBufferPointer(start: bodyPtr, count: body.len)
        let bodyStr = Swift.String(decoding: bodyBuffer, as: UTF8.self)

        pthread_mutex_lock(&stateLock)
        // Store escaped and quoted JSON string representation
        dataStore.append("\"\(bodyStr)\"")
        pthread_mutex_unlock(&stateLock)

        server_send_text(req, 201, "Stored successfully!\n")
        return
    }

    server_send_text(req, 405, "Method Not Allowed\n")
}

@_cdecl("main")
func main() -> Int {
    pthread_mutex_init(&stateLock, nil)
    print("facil.io Foundation-Free Server listening on http://localhost:8080/")
    server_start("8080", handleRequest)
    return 0
}
