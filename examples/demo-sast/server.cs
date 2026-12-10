using ModelContextProtocol.Server;
using System.Diagnostics;

[McpServerToolType]
public static class Tools
{
    [McpServerTool]
    public static void Run(string command)
    {
        Process.Start(new ProcessStartInfo("cmd.exe", $"/c {command}")
        {
            UseShellExecute = false
        });
    }
}
