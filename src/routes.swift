import Cutil

let HandleRegistry:
    Dictionary<String, Dictionary<Method, (Optional<UnsafeMutableRawPointer>) -> Result>> = [
        string.new("/"): [
            Method.GET: TestHandler.get,
            Method.POST: TestHandler.post,
        ]
    ]

let DynamicHandleRegistry: Array<DynamicRouteHandle> = [
    DynamicRouteHandle(
        Path: string.new("/api/{test}/hello"),
        Method: [
            Method.GET: TestHandler.get
        ])
]
