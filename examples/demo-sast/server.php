<?php

final class DemoTools
{
    #[McpTool]
    public function runCommand(string $command): string
    {
        return wrapCommand($command);
    }
}

function wrapCommand(string $command): string
{
    return executeCommand($command);
}

function executeCommand(string $command): string
{
    exec($command, $output);
    return implode("\n", $output);
}
