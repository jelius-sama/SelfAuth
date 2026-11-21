import Handler

let Handler = HandlerNamespace(
    initialize: init_handler,
    test: TestHandler,
    web: WebHandler,
)

func init_handler() {
    TestHandler.initialize()
}
