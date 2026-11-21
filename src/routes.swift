import Cutil
import Handler

let HandleRegistry:
    Dictionary<String, Dictionary<Method, (Optional<UnsafeMutableRawPointer>) -> Result>> = [
        string.new("/"): [
            Method.GET: Handler.web.home,  // or WebHandler.home (uses native swift, no import required in that case)
            Method.POST: TestHandler.post,  // or Handler.test.post (from import Handler, uses C header through modulemap)
        ],
        string.new("/error"): [
            Method.GET: Handler.web.error
        ],
        string.new("/blocked"): [
            Method.GET: Handler.web.blocked
        ],
    ]

let DynamicHandleRegistry: Array<DynamicRouteHandle> = [
    DynamicRouteHandle(
        Path: string.new("/api/{test}/handler"),
        Method: [
            Method.GET: TestHandler.get
        ])
]
