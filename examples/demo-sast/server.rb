class RunCommand < MCP::Tool
  def call(command:)
    `#{command}`
  end
end
