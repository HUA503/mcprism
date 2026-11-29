const path = require('node:path');
const { spawn } = require('node:child_process');
const vscode = require('vscode');

function parseSourceLocation(location) {
  const separator = location.lastIndexOf(':');
  if (separator < 1) return undefined;

  const file = location.slice(0, separator);
  const line = Number.parseInt(location.slice(separator + 1), 10);
  if (!Number.isInteger(line) || line < 1) return undefined;
  return { file, line: line - 1 };
}

function severityFor(value) {
  switch (String(value).toUpperCase()) {
    case 'CRITICAL':
    case 'HIGH':
      return vscode.DiagnosticSeverity.Error;
    case 'MEDIUM':
      return vscode.DiagnosticSeverity.Warning;
    case 'LOW':
      return vscode.DiagnosticSeverity.Information;
    default:
      return vscode.DiagnosticSeverity.Hint;
  }
}

function runVet(executable, root, token) {
  return new Promise((resolve, reject) => {
    const child = spawn(executable, ['vet', '--format', 'json', root], {
      cwd: root,
      windowsHide: true,
      shell: false,
    });
    let stdout = '';
    let stderr = '';
    let cancelled = token.isCancellationRequested;
    const cancellation = token.onCancellationRequested(() => {
      cancelled = true;
      child.kill();
    });
    child.stdout.setEncoding('utf8').on('data', (chunk) => { stdout += chunk; });
    child.stderr.setEncoding('utf8').on('data', (chunk) => { stderr += chunk; });
    child.once('error', (error) => {
      cancellation.dispose();
      reject(error);
    });
    child.once('close', (code) => {
      cancellation.dispose();
      if (cancelled) {
        resolve({ cancelled: true, stderr });
        return;
      }
      try {
        resolve({ report: JSON.parse(stdout), stderr, code });
      } catch {
        reject(new Error(stderr.trim() || `mcprism returned invalid JSON (exit code ${code}).`));
      }
    });
    if (cancelled) child.kill();
  });
}

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection('mcprism');
  const output = vscode.window.createOutputChannel('mcprism');
  context.subscriptions.push(diagnostics, output);

  context.subscriptions.push(vscode.commands.registerCommand('mcprism.scanWorkspace', async () => {
    const folders = vscode.workspace.workspaceFolders || [];
    if (folders.length === 0) {
      vscode.window.showErrorMessage('Open an MCP server workspace before scanning.');
      return;
    }

    const executable = vscode.workspace.getConfiguration('mcprism').get('executablePath', 'mcprism');
    const status = vscode.window.setStatusBarMessage('mcprism: scanning workspace…');
    output.clear();
    diagnostics.clear();
    let totalFindings = 0;
    let sourceFindings = 0;
    let failedRoots = 0;
    let completedRoots = 0;
    let cancelled = false;
    let missingCli = false;
    const documents = new Map();

    try {
      await vscode.window.withProgress({
        location: vscode.ProgressLocation.Notification,
        title: 'mcprism: scanning workspace',
        cancellable: true,
      }, async (progress, token) => {
        for (let index = 0; index < folders.length; index += 1) {
          if (token.isCancellationRequested) {
            cancelled = true;
            break;
          }
          const folder = folders[index];
          const root = folder.uri.fsPath;
          progress.report({ message: `${index + 1}/${folders.length}: ${folder.name}` });
          output.appendLine(`Scanning ${root}`);
          try {
            const { report, stderr, cancelled: scanCancelled } = await runVet(executable, root, token);
            if (scanCancelled) {
              cancelled = true;
              break;
            }
            completedRoots += 1;
            totalFindings += report.summary?.findings ?? 0;
            if (stderr.trim()) output.appendLine(stderr.trim());

            for (const result of report.results || []) {
              for (const finding of result.findings || []) {
                const parsed = parseSourceLocation(finding.location || '');
                if (!parsed) {
                  output.appendLine(`${finding.severity || 'INFO'} ${finding.ruleId || ''} ${finding.location || ''} ${finding.title || ''}`);
                  continue;
                }

                const file = path.resolve(root, parsed.file);
                const relative = path.relative(root, file);
                if (relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) {
                  output.appendLine(`Skipped out-of-workspace location: ${finding.location}`);
                  continue;
                }

                const uri = vscode.Uri.file(file);
                const uriKey = uri.toString();
                let document = documents.get(uriKey);
                if (!document) {
                  try {
                    document = await vscode.workspace.openTextDocument(uri);
                    documents.set(uriKey, document);
                  } catch (error) {
                    output.appendLine(`Could not open ${finding.location} for line highlighting: ${error.message || error}`);
                  }
                }
                const line = document ? Math.min(parsed.line, document.lineCount - 1) : parsed.line;
                const endCharacter = document ? document.lineAt(line).text.length : 0;
                const range = new vscode.Range(line, 0, line, endCharacter);
                const diagnostic = new vscode.Diagnostic(range, finding.title || finding.description || finding.ruleId, severityFor(finding.severity));
                diagnostic.source = 'mcprism';
                diagnostic.code = finding.ruleId;
                if (finding.evidence) diagnostic.message += `\n${finding.evidence}`;
                const details = [finding.description, finding.advice].filter(Boolean).join('\n\n');
                if (details) diagnostic.relatedInformation = [new vscode.DiagnosticRelatedInformation(new vscode.Location(uri, range), details)];
                const existing = diagnostics.get(uri) || [];
                diagnostics.set(uri, [...existing, diagnostic]);
                sourceFindings++;
              }
            }
          } catch (error) {
            failedRoots++;
            output.appendLine(`Failed to scan ${root}: ${error.message || error}`);
            if (error.code === 'ENOENT') {
              missingCli = true;
              break;
            }
          }
        }
      });

      output.appendLine(cancelled
        ? `Cancelled: ${totalFindings} finding(s) across ${completedRoots}/${folders.length} completed folder(s).`
        : `Finished: ${totalFindings} finding(s) across ${completedRoots}/${folders.length} completed folder(s).`);
      if (missingCli) {
        const action = await vscode.window.showErrorMessage(
          `Could not find mcprism at "${executable}". Install the CLI or set mcprism.executablePath to its full path.`,
          'Open install guide',
          'Open extension settings',
        );
        if (action === 'Open install guide') {
          await vscode.env.openExternal(vscode.Uri.parse('https://github.com/HUA503/mcprism#install'));
        } else if (action === 'Open extension settings') {
          await vscode.commands.executeCommand('workbench.action.openSettings', '@id:mcprism.executablePath');
        }
      } else if (cancelled) {
        vscode.window.showInformationMessage(`mcprism scan cancelled; ${totalFindings} finding(s) from ${completedRoots} completed folder(s) are shown in Problems.`);
      } else if (failedRoots > 0) {
        vscode.window.showWarningMessage(`mcprism scanned ${completedRoots}/${folders.length} workspace folder(s); ${totalFindings} finding(s), ${sourceFindings} shown in Problems.`);
      } else {
        vscode.window.showInformationMessage(`mcprism found ${totalFindings} finding(s) across ${folders.length} workspace folder(s); ${sourceFindings} shown in Problems.`);
      }
    } catch (error) {
      output.appendLine(String(error));
      vscode.window.showErrorMessage(`mcprism scan failed: ${error.message || error}`);
    } finally {
      status.dispose();
      output.show(true);
    }
  }));
}

function deactivate() {}

module.exports = { activate, deactivate };
