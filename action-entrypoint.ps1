$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    [Console]::Error.WriteLine("mcprism action: $Message")
    exit 2
}

$version = $env:MC_PRISM_VERSION
if ([string]::IsNullOrWhiteSpace($version)) {
    $version = $env:MC_PRISM_ACTION_REF -replace '^refs/tags/', ''
}
if ($version -notmatch '^v\d+\.\d+\.\d+([.-][0-9A-Za-z.-]+)?$') {
    Fail 'set version to a release tag such as v0.17.0, or pin this action to a release tag'
}

$inventoryTarget = $env:MC_PRISM_INVENTORY_TARGET
$inventoryBaseline = $env:MC_PRISM_INVENTORY_BASELINE
if ($inventoryTarget -and -not $inventoryBaseline) {
    Fail 'inventory-target requires inventory-baseline'
}
if (-not $inventoryTarget -and $inventoryBaseline) {
    Fail 'inventory-baseline requires inventory-target'
}

switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
    'X64' { $arch = 'amd64' }
    'Arm64' { $arch = 'arm64' }
    default { Fail "unsupported Windows architecture: $([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture)" }
}

$archive = "mcprism_windows_${arch}.zip"
$base = "https://github.com/HUA503/mcprism/releases/download/$version"
$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ([guid]::NewGuid().ToString('N'))
[void][System.IO.Directory]::CreateDirectory($tmpDir)

try {
    $archivePath = Join-Path $tmpDir $archive
    $checksumsPath = Join-Path $tmpDir 'checksums.txt'
    foreach ($download in @(@{ Url = "$base/$archive"; Path = $archivePath }, @{ Url = "$base/checksums.txt"; Path = $checksumsPath })) {
        & curl.exe --fail --location --silent --show-error --retry 3 $download.Url --output $download.Path
        if ($LASTEXITCODE -ne 0) {
            Fail "download failed: $($download.Url)"
        }
    }

    $checksumLine = Get-Content -LiteralPath $checksumsPath | Where-Object {
        $columns = $_.Trim() -split '\s+'
        $filename = $columns[-1]
        if ($filename.StartsWith('*')) {
            $filename = $filename.Substring(1)
        }
        $columns.Count -ge 2 -and $filename -ceq $archive
    } | Select-Object -First 1
    if (-not $checksumLine) {
        Fail "no SHA-256 checksum found for $archive in release $version"
    }
    $expected = ($checksumLine -split '\s+')[0].ToLowerInvariant()
    if ($expected -notmatch '^[0-9a-f]{64}$') {
        Fail "no valid SHA-256 checksum found for $archive in release $version"
    }
    $actual = (Get-FileHash -LiteralPath $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -cne $expected) {
        Fail "SHA-256 verification failed for $archive"
    }

    Expand-Archive -LiteralPath $archivePath -DestinationPath $tmpDir -Force
    $binary = Join-Path $tmpDir 'mcprism.exe'
    if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) {
        Fail 'release archive does not contain mcprism.exe'
    }

    $workspace = $env:GITHUB_WORKSPACE
    if ([string]::IsNullOrWhiteSpace($workspace)) {
        $workspace = $PWD.Path
    }
    $scanConfig = $env:MC_PRISM_SCAN_CONFIG
    if ([string]::IsNullOrWhiteSpace($scanConfig)) { $scanConfig = 'true' }
    if ($scanConfig -notin @('true', 'false')) {
        Fail 'scan-config must be true or false'
    }
    $failOnCoverageWarning = $env:MC_PRISM_FAIL_ON_COVERAGE_WARNING
    if ([string]::IsNullOrWhiteSpace($failOnCoverageWarning)) { $failOnCoverageWarning = 'false' }
    if ($failOnCoverageWarning -notin @('true', 'false')) {
        Fail 'fail-on-coverage-warning must be true or false'
    }
    $annotations = $env:MC_PRISM_ANNOTATIONS
    if ([string]::IsNullOrWhiteSpace($annotations)) { $annotations = 'true' }
    if ($annotations -notin @('true', 'false')) {
        Fail 'annotations must be true or false'
    }
    $sourceTarget = $env:MC_PRISM_SOURCE_TARGET
    if ($scanConfig -eq 'false' -and [string]::IsNullOrWhiteSpace($sourceTarget)) {
        Fail 'set scan-config to true or provide source-target'
    }

    $sarifFile = ''
    $sarifPath = ''
    if ($scanConfig -eq 'true') {
        $sarifFile = $env:MC_PRISM_SARIF_FILE
        if ([string]::IsNullOrWhiteSpace($sarifFile)) {
            $sarifFile = 'mcprism.sarif'
        }
        if ([System.IO.Path]::IsPathRooted($sarifFile)) {
            Fail 'sarif-file must be a workspace-relative path'
        }
        $sarifPath = Join-Path $workspace $sarifFile
        $sarifParent = Split-Path -Parent $sarifPath
        if ($sarifParent) {
            [void][System.IO.Directory]::CreateDirectory($sarifParent)
        }
    }

    $sourceSarifFile = ''
    $sourceSarifPath = ''
    if (-not [string]::IsNullOrWhiteSpace($sourceTarget)) {
        $sourceSarifFile = $env:MC_PRISM_SOURCE_SARIF_FILE
        if ([string]::IsNullOrWhiteSpace($sourceSarifFile)) {
            $sourceSarifFile = 'mcprism-source.sarif'
        }
        if ([System.IO.Path]::IsPathRooted($sourceSarifFile)) {
            Fail 'source-sarif-file must be a workspace-relative path'
        }
        if ($scanConfig -eq 'true' -and $sourceSarifFile -ceq $sarifFile) {
            Fail 'source-sarif-file must differ from sarif-file'
        }
        $sourceSarifPath = Join-Path $workspace $sourceSarifFile
        $sourceSarifParent = Split-Path -Parent $sourceSarifPath
        if ($sourceSarifParent) {
            [void][System.IO.Directory]::CreateDirectory($sourceSarifParent)
        }
    }

    $scanArgs = @()
    if ($scanConfig -eq 'true') {
        $target = $env:MC_PRISM_TARGET
        if ([string]::IsNullOrWhiteSpace($target)) {
            $target = '.'
        }
        $scanArgs = @('scan', $target, '--format', 'sarif', '--output', $sarifPath)
        if ($env:MC_PRISM_PROFILE) { $scanArgs += @('--profile', $env:MC_PRISM_PROFILE) }
        if ($env:MC_PRISM_POLICY) { $scanArgs += @('--policy', $env:MC_PRISM_POLICY) }
        if ($env:MC_PRISM_SUPPRESSIONS) { $scanArgs += @('--suppressions', $env:MC_PRISM_SUPPRESSIONS) }
        if ($env:MC_PRISM_BASELINE) { $scanArgs += @('--baseline', $env:MC_PRISM_BASELINE) }
        if ($env:MC_PRISM_FAIL_ON) { $scanArgs += @('--fail-on', $env:MC_PRISM_FAIL_ON) }
        if ($failOnCoverageWarning -eq 'true') { $scanArgs += '--fail-on-coverage-warning' }
    }

    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::AppendAllText($env:GITHUB_OUTPUT, "sarif-file=$sarifFile`nsource-sarif-file=$sourceSarifFile`nversion=$version`n", $utf8NoBom)

    $scanStatus = 0
    if ($scanConfig -eq 'true') {
        & $binary @scanArgs
        $scanStatus = $LASTEXITCODE
    }
    $sourceStatus = 0
    if (-not [string]::IsNullOrWhiteSpace($sourceTarget)) {
        $sourceArgs = @('vet', $sourceTarget, '--format', 'sarif', '--output', $sourceSarifPath)
        if ($env:MC_PRISM_PROFILE) { $sourceArgs += @('--profile', $env:MC_PRISM_PROFILE) }
        if ($env:MC_PRISM_POLICY) { $sourceArgs += @('--policy', $env:MC_PRISM_POLICY) }
        if ($env:MC_PRISM_SUPPRESSIONS) { $sourceArgs += @('--suppressions', $env:MC_PRISM_SUPPRESSIONS) }
        if ($env:MC_PRISM_BASELINE) { $sourceArgs += @('--baseline', $env:MC_PRISM_BASELINE) }
        if ($env:MC_PRISM_FAIL_ON) { $sourceArgs += @('--fail-on', $env:MC_PRISM_FAIL_ON) }
        if ($failOnCoverageWarning -eq 'true') { $sourceArgs += '--fail-on-coverage-warning' }
        & $binary @sourceArgs
        $sourceStatus = $LASTEXITCODE
    }
    $inventoryStatus = 'skipped'
    $inventoryExit = 0
    if ($inventoryBaseline -and $scanStatus -ne 2 -and $sourceStatus -ne 2) {
        & $binary inventory verify $inventoryTarget --baseline $inventoryBaseline
        $inventoryExit = $LASTEXITCODE
        switch ($inventoryExit) {
            0 { $inventoryStatus = 'passed' }
            1 { $inventoryStatus = 'drift' }
            default { $inventoryStatus = 'error' }
        }
    }
    [System.IO.File]::AppendAllText($env:GITHUB_OUTPUT, "inventory-status=$inventoryStatus`n", $utf8NoBom)

    function Get-SarifCounts([string]$Path) {
        if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            return $null
        }
        try {
            $document = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
            $results = @()
            foreach ($run in $document.runs) {
                foreach ($finding in $run.results) { $results += $finding }
            }
            $coverageMessages = @(
                foreach ($run in $document.runs) {
                    foreach ($invocation in $run.invocations) {
                        foreach ($notification in $invocation.toolExecutionNotifications) {
                            if ($notification.level -eq 'warning') {
                                [System.Net.WebUtility]::HtmlEncode([string]$notification.message.text)
                            }
                        }
                    }
                }
            )
            return [pscustomobject]@{
                Total = $results.Count
                Errors = @($results | Where-Object { $_.level -eq 'error' }).Count
                Warnings = @($results | Where-Object { $_.level -eq 'warning' }).Count
                Notes = @($results | Where-Object { $_.level -eq 'note' }).Count
                CoverageWarnings = $coverageMessages.Count
                CoverageMessages = $coverageMessages
            }
        }
        catch { return $null }
    }

    function Get-SarifSummaryLines([string]$Path, [string]$Label) {
        if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            return
        }
        try {
            $document = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
            $findings = @(
                foreach ($run in $document.runs) {
                    foreach ($finding in $run.results) { $finding }
                }
            )
            $ordered = $findings | Sort-Object {
                switch ([string]$_.level) {
                    'error' { 0 }
                    'warning' { 1 }
                    default { 2 }
                }
            } | Select-Object -First 5
            foreach ($finding in $ordered) {
                $location = ''
                $line = 0
                if ($finding.locations.Count -gt 0) {
                    $physical = $finding.locations[0].physicalLocation
                    if ($physical.artifactLocation.uri) { $location = [string]$physical.artifactLocation.uri }
                    if ($physical.region.startLine -gt 0) { $line = [int]$physical.region.startLine }
                }
                if ($line -gt 0) { $location += ":$line" }
                $level = if ([string]::IsNullOrWhiteSpace([string]$finding.level)) { 'warning' } else { ([string]$finding.level).ToUpperInvariant() }
                $rule = if ([string]::IsNullOrWhiteSpace([string]$finding.ruleId)) { 'mcprism' } else { [string]$finding.ruleId }
                $message = if ([string]::IsNullOrWhiteSpace([string]$finding.message.text)) { 'Finding detected' } else { [string]$finding.message.text }
                $text = "$Label [$level] $rule $location $message" -replace '[\r\n\t]+', ' '
                [System.Net.WebUtility]::HtmlEncode($text)
            }
        }
        catch { return }
    }

    function ConvertTo-GitHubCommandData([string]$Value) {
        return $Value.Replace('%', '%25').Replace("`r", '%0D').Replace("`n", '%0A')
    }
    function ConvertTo-GitHubCommandProperty([string]$Value) {
        return (ConvertTo-GitHubCommandData $Value).Replace(':', '%3A').Replace(',', '%2C')
    }
    function Write-GitHubAnnotations([string]$Path) {
        if ($annotations -ne 'true' -or [string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
            return
        }
        try {
            $document = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
            $findings = @(
                foreach ($run in $document.runs) {
                    foreach ($finding in $run.results) { $finding }
                }
            )
            foreach ($finding in ($findings | Select-Object -First 25)) {
                $command = switch ([string]$finding.level) {
                    'error' { 'error' }
                    'note' { 'notice' }
                    default { 'warning' }
                }
                $properties = @()
                $location = $finding.locations | Select-Object -First 1
                $physical = $location.physicalLocation
                $file = [string]$physical.artifactLocation.uri
                if (-not [string]::IsNullOrWhiteSpace($file)) {
                    $properties += "file=$(ConvertTo-GitHubCommandProperty $file)"
                }
                $line = $physical.region.startLine
                if ($null -ne $line -and [long]$line -gt 0) {
                    $properties += "line=$line"
                }
                $rule = [string]$finding.ruleId
                if ([string]::IsNullOrWhiteSpace($rule)) { $rule = 'mcprism' }
                $properties += "title=$(ConvertTo-GitHubCommandProperty $rule)"
                $message = [string]$finding.message.text
                if ([string]::IsNullOrWhiteSpace($message)) { $message = 'Finding detected' }
                $prefix = if ($properties.Count -gt 0) { " $($properties -join ',')" } else { '' }
                [Console]::Out.WriteLine("::$command$prefix::$(ConvertTo-GitHubCommandData $message)")
            }
        }
        catch {
            [Console]::Error.WriteLine("mcprism action: could not emit annotations from $Path")
        }
    }

    $configCounts = Get-SarifCounts $sarifPath
    $sourceCounts = Get-SarifCounts $sourceSarifPath
    Write-GitHubAnnotations $sarifPath
    Write-GitHubAnnotations $sourceSarifPath
    $coverageWarningCount = 0
    $coverageWarningMessages = @()
    if ($configCounts) {
        $coverageWarningCount += $configCounts.CoverageWarnings
        $coverageWarningMessages += $configCounts.CoverageMessages
    }
    if ($sourceCounts) {
        $coverageWarningCount += $sourceCounts.CoverageWarnings
        $coverageWarningMessages += $sourceCounts.CoverageMessages
    }
    $configTotal = if ($configCounts) { [string]$configCounts.Total } else { '' }
    $sourceTotal = if ($sourceCounts) { [string]$sourceCounts.Total } else { '' }
    [System.IO.File]::AppendAllText($env:GITHUB_OUTPUT, "findings-count=$configTotal`nsource-findings-count=$sourceTotal`ncoverage-warning-count=$coverageWarningCount`n", $utf8NoBom)

    if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_STEP_SUMMARY)) {
        $summary = [System.Text.StringBuilder]::new()
        [void]$summary.AppendLine('## mcprism security scan')
        if ($scanConfig -eq 'true') {
            if ($configCounts) {
                [void]$summary.AppendLine("- MCP config: **$($configCounts.Total)** findings ($($configCounts.Errors) high/critical, $($configCounts.Warnings) medium, $($configCounts.Notes) low/info)")
            } else {
                [void]$summary.AppendLine('- MCP config: Finding counts are unavailable; see the action logs and SARIF report.')
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($sourceTarget)) {
            if ($sourceCounts) {
                [void]$summary.AppendLine("- Source code: **$($sourceCounts.Total)** findings ($($sourceCounts.Errors) high/critical, $($sourceCounts.Warnings) medium, $($sourceCounts.Notes) low/info)")
            } else {
                [void]$summary.AppendLine('- Source code: Finding counts are unavailable; see the action logs and SARIF report.')
            }
        }
        $summaryFindings = @(
            (Get-SarifSummaryLines -Path $sarifPath -Label 'MCP config')
            (Get-SarifSummaryLines -Path $sourceSarifPath -Label 'Source code')
        ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }
        if ($summaryFindings.Count -gt 0) {
            [void]$summary.AppendLine()
            [void]$summary.AppendLine('<details><summary>Top findings (up to 5 per report)</summary>')
            [void]$summary.AppendLine()
            [void]$summary.AppendLine('<pre>')
            foreach ($finding in $summaryFindings) { [void]$summary.AppendLine([string]$finding) }
            [void]$summary.AppendLine('</pre>')
            [void]$summary.AppendLine('</details>')
        }
        if ($coverageWarningCount -gt 0) {
            [void]$summary.AppendLine("- **$coverageWarningCount SAST coverage warning(s):** some source files or directories were skipped; review the SARIF invocation warnings.")
            if ($coverageWarningMessages.Count -gt 0) {
                [void]$summary.AppendLine()
                [void]$summary.AppendLine('<details><summary>Skipped source paths</summary>')
                [void]$summary.AppendLine()
                [void]$summary.AppendLine('<pre>')
                foreach ($message in $coverageWarningMessages) { [void]$summary.AppendLine($message) }
                [void]$summary.AppendLine('</pre>')
                [void]$summary.AppendLine('</details>')
            }
        }
        [void]$summary.AppendLine()
        if ($annotations -eq 'true') {
            [void]$summary.AppendLine('The action emits up to 25 inline workflow annotations per report. Upload SARIF with `github/codeql-action/upload-sarif` to retain findings in code scanning.')
        } else {
            [void]$summary.AppendLine('Upload SARIF with `github/codeql-action/upload-sarif` to view findings inline in code scanning.')
        }
        [System.IO.File]::AppendAllText($env:GITHUB_STEP_SUMMARY, $summary.ToString(), $utf8NoBom)
    }

    if ($scanStatus -eq 2 -or $sourceStatus -eq 2 -or $inventoryExit -eq 2) {
        exit 2
    }
    if ($scanStatus -ne 0 -or $sourceStatus -ne 0 -or $inventoryExit -ne 0) {
        exit 1
    }
    exit 0
}
finally {
    if (Test-Path -LiteralPath $tmpDir) {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force
    }
}
