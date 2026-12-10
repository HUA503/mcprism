class RunCommand < MCP::Tool
  def call(command:)
    execute(command:)
  end

  private

  def execute(command:)
    run(command:)
  end

  def run(command:)
    system command
  end
end
