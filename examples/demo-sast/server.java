class DemoTools {
    void register(Server server) {
        server.callHandler((exchange, request) -> {
            String command = request.arguments().get("command").toString();
            Runtime.getRuntime().exec(command);
            return null;
        });
    }
}
