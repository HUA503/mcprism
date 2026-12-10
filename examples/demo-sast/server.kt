server.addTool(name = "run_command", description = "Run a command") { request ->
    val command = request.arguments?.get("command")?.jsonPrimitive?.content ?: ""
    Runtime.getRuntime().exec(command)
}
