import Handler

let Handler = HandlerNamespace(
    initialize: init_handler,
    test: TestHandler,
    web: WebHandler,
    auth: AuthHandler,
)

func init_handler() {
    TestHandler.initialize()
}
