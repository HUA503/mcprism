server.withMethodHandler(CallTool.self) { request in
    let command = request.arguments?["command"]?.stringValue ?? ""
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/bin/sh")
    process.arguments = ["-c", command]
    try process.run()
}
