import * as vscode from 'vscode'
import * as cp from 'child_process'
import * as path from 'path'

let diagnosticCollection: vscode.DiagnosticCollection

export function activate(context: vscode.ExtensionContext): void {
  diagnosticCollection = vscode.languages.createDiagnosticCollection('sorark')
  context.subscriptions.push(diagnosticCollection)

  context.subscriptions.push(
    vscode.commands.registerCommand('sorark.runLint', () => runLint()),
    vscode.commands.registerCommand('sorark.runInspect', () => runInspect()),
  )

  const config = vscode.workspace.getConfiguration('sorark')
  if (config.get<boolean>('lintOnSave', true)) {
    context.subscriptions.push(
      vscode.workspace.onDidSaveTextDocument((doc) => {
        if (doc.languageId === 'rust') {
          runLint()
        }
      }),
    )
  }
}

export function deactivate(): void {
  diagnosticCollection?.dispose()
}

function sorarkBin(): string {
  return vscode.workspace.getConfiguration('sorark').get<string>('binaryPath', 'sorark')
}

function workspaceRoot(): string | undefined {
  return vscode.workspace.workspaceFolders?.[0]?.uri.fsPath
}

function runLint(): void {
  const root = workspaceRoot()
  if (!root) {
    vscode.window.showWarningMessage('SORARK: No workspace folder open.')
    return
  }

  const bin = sorarkBin()
  cp.exec(`${bin} lint --format json .`, { cwd: root }, (err, stdout, stderr) => {
    if (stderr) {
      vscode.window.showErrorMessage(`SORARK: ${stderr.trim()}`)
    }
    if (!stdout) return

    try {
      const report = JSON.parse(stdout) as {
        diagnostics: Array<{
          rule_id: string
          severity: string
          message: string
          span?: { file: string; line: number; column: number }
        }>
      }
      diagnosticCollection.clear()
      const byFile = new Map<string, vscode.Diagnostic[]>()

      for (const d of report.diagnostics) {
        const file = d.span?.file ?? ''
        const line = Math.max(0, (d.span?.line ?? 1) - 1)
        const col = Math.max(0, (d.span?.column ?? 1) - 1)
        const range = new vscode.Range(line, col, line, col + 1)
        const severity =
          d.severity === 'error'
            ? vscode.DiagnosticSeverity.Error
            : d.severity === 'warning'
              ? vscode.DiagnosticSeverity.Warning
              : vscode.DiagnosticSeverity.Information
        const diag = new vscode.Diagnostic(range, `[${d.rule_id}] ${d.message}`, severity)
        diag.source = 'sorark'
        const absFile = path.isAbsolute(file) ? file : path.join(root, file)
        const existing = byFile.get(absFile) ?? []
        existing.push(diag)
        byFile.set(absFile, existing)
      }

      for (const [file, diags] of byFile) {
        diagnosticCollection.set(vscode.Uri.file(file), diags)
      }
    } catch {
      vscode.window.showErrorMessage('SORARK: Failed to parse lint output.')
    }
  })
}

function runInspect(): void {
  vscode.window
    .showOpenDialog({
      canSelectFiles: true,
      canSelectFolders: false,
      filters: { 'WASM Binary': ['wasm'] },
      title: 'Select a Soroban .wasm binary to inspect',
    })
    .then((uris) => {
      const uri = uris?.[0]
      if (!uri) return
      const bin = sorarkBin()
      const root = workspaceRoot() ?? path.dirname(uri.fsPath)
      cp.exec(
        `${bin} inspect --format markdown "${uri.fsPath}"`,
        { cwd: root },
        (err, stdout, stderr) => {
          if (stderr) {
            vscode.window.showErrorMessage(`SORARK inspect: ${stderr.trim()}`)
          }
          if (!stdout) return
          const panel = vscode.window.createWebviewPanel(
            'sorarkInspect',
            `SORARK Inspect: ${path.basename(uri.fsPath)}`,
            vscode.ViewColumn.One,
            {},
          )
          panel.webview.html = markdownToHtml(stdout)
        },
      )
    })
}

function markdownToHtml(md: string): string {
  const escaped = md
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
  return `<!DOCTYPE html><html><body><pre>${escaped}</pre></body></html>`
}
