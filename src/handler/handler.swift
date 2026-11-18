import Handler

let Handler = handler_namespace(
    initialize: init_handler,
    test: TestHandler,
)

func init_handler() {
    initTestHandler()
}
