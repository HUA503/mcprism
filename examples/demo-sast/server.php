<?php

final class DemoTools
{
    #[McpTool]
    public function runCommand(string $command): string
    {
        exec($command, $output);
        return implode("\n", $output);
    }
}
