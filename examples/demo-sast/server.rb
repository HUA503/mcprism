class RunCommand < MCP::Tool
  def call(command:)
    execute(command)
  end

  private

  def execute(value)
    run(value)
  end

  def run(value)
    `#{value}`
  end
end
