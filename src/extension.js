const fs = require('node:fs');
const path = require('node:path');
const vscode = require('vscode');
const { McpSecWasmKernel } = require('./wasm_kernel');
const { isMcpCandidate } = require('./mcp_scanner');
const { isOpenApiCandidate, auditDocumentContent, toSarif, probeRemoteOpenApiOrMcp } = require('./openapi_analyzer');
const { renderAuditHtml } = require('./webview');

let cachedKernel = null;

function getKernel() {
  if (!cachedKernel) {
    cachedKernel = new McpSecWasmKernel();
  }
  return cachedKernel;
}

function readConfig() {
  const cfg = vscode.workspace.getConfiguration('neuramanceOpenApiMcp');
  return {
    autoAuditOnSave: cfg.get('autoAuditOnSave', true),
    maxPoison: cfg.get('maxPoison', 0),
    maxSecrets: cfg.get('maxSecrets', 0),
    maxDangerousExec: cfg.get('maxDangerousExec', 0),
    maxTokenBloat: cfg.get('maxTokenBloat', 5),
    maxToolTokens: cfg.get('maxToolTokens', 600),
    maxTotalSchemaTokens: cfg.get('maxTotalSchemaTokens', 4000),
    timeoutMs: cfg.get('timeoutMs', 10000),
    upgradeUrl: cfg.get('upgradeUrl', 'https://buy.stripe.com/fZueVcgVJ0R78ms6SIeUU0h'),
  };
}

function toDiagnostics(findings) {
  return findings.map((f) => {
    const lineIdx = Math.max(0, (Number(f.line) || 1) - 1);
    const range = new vscode.Range(lineIdx, 0, lineIdx, 200);
    const sev = f.severity === 'warning'
      ? vscode.DiagnosticSeverity.Warning
      : vscode.DiagnosticSeverity.Error;
    const diag = new vscode.Diagnostic(range, `[${f.id}] ${f.message}`, sev);
    diag.source = 'neuramance-openapi-mcp-guard';
    diag.code = f.id;
    return diag;
  });
}

function showReportPanel(report, cfg) {
  const panel = vscode.window.createWebviewPanel(
    'neuramanceOpenApiMcpReport',
    `Audit: ${path.basename(report.file)} (${report.policy.decision})`,
    vscode.ViewColumn.Beside,
    { enableScripts: true }
  );
  panel.webview.html = renderAuditHtml(report, cfg.upgradeUrl);
  panel.webview.onDidReceiveMessage(async (msg) => {
    if (!msg || typeof msg !== 'object') {
      return;
    }
    if (msg.type === 'copy' && typeof msg.text === 'string') {
      await vscode.env.clipboard.writeText(msg.text);
      vscode.window.showInformationMessage('Copied snippet to clipboard.');
    } else if (msg.type === 'upgrade') {
      await vscode.env.openExternal(vscode.Uri.parse(cfg.upgradeUrl));
    }
  });
}

function auditOpenDocument(doc, collection, cfg) {
  if (!doc || doc.uri.scheme !== 'file') {
    return null;
  }
  const relPath = vscode.workspace.asRelativePath(doc.uri, false);
  const text = doc.getText();
  if (!isOpenApiCandidate(relPath, text) && !isMcpCandidate(relPath, text.slice(0, 4096))) {
    collection.delete(doc.uri);
    return null;
  }
  const report = auditDocumentContent(text, relPath, getKernel(), cfg);
  collection.set(doc.uri, toDiagnostics(report.findings));
  return report;
}

function activate(context) {
  const collection = vscode.languages.createDiagnosticCollection('neuramance-openapi-mcp-guard');
  context.subscriptions.push(collection);

  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 95);
  statusBar.command = 'neuramanceOpenApiMcp.auditFile';
  statusBar.text = '$(shield) OpenAPI/MCP Guard';
  statusBar.tooltip = 'Audit active OpenAPI spec or MCP config locally with 0-import Wasm64 kernel';
  statusBar.show();
  context.subscriptions.push(statusBar);

  const refreshDoc = (doc) => {
    const cfg = readConfig();
    if (!cfg.autoAuditOnSave) {
      return;
    }
    const report = auditOpenDocument(doc, collection, cfg);
    if (report) {
      statusBar.text = `$(shield) ${report.policy.decision} (${report.findings.length})`;
    }
  };

  context.subscriptions.push(
    vscode.workspace.onDidSaveTextDocument(refreshDoc),
    vscode.workspace.onDidOpenTextDocument(refreshDoc),
    vscode.commands.registerCommand('neuramanceOpenApiMcp.auditFile', () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showWarningMessage('Open an OpenAPI spec or MCP config file first.');
        return;
      }
      const cfg = readConfig();
      const relPath = vscode.workspace.asRelativePath(editor.document.uri, false);
      const report = auditDocumentContent(editor.document.getText(), relPath, getKernel(), cfg);
      collection.set(editor.document.uri, toDiagnostics(report.findings));
      statusBar.text = `$(shield) ${report.policy.decision} (${report.findings.length})`;
      showReportPanel(report, cfg);
    }),
    vscode.commands.registerCommand('neuramanceOpenApiMcp.auditWorkspace', async () => {
      const cfg = readConfig();
      const uris = await vscode.workspace.findFiles(
        '**/{mcp.json,.mcp.json,claude_desktop_config.json,server-card.json,ai-catalog.json,openapi.json,openapi.yaml,openapi.yml,swagger.json,swagger.yaml,AGENTS.md,SKILL.md}',
        '**/{node_modules,.git,dist,target}/**',
        100
      );
      let totalFindings = 0;
      let failedFiles = 0;
      for (const uri of uris) {
        const text = fs.readFileSync(uri.fsPath, 'utf-8');
        const relPath = vscode.workspace.asRelativePath(uri, false);
        const report = auditDocumentContent(text, relPath, getKernel(), cfg);
        collection.set(uri, toDiagnostics(report.findings));
        totalFindings += report.findings.length;
        if (report.policy.decision !== 'PASS') {
          failedFiles += 1;
        }
      }
      vscode.window.showInformationMessage(
        `Neuramance OpenAPI/MCP Guard scanned ${uris.length} files: ${totalFindings} findings across ${failedFiles} failing files.`
      );
    }),
    vscode.commands.registerCommand('neuramanceOpenApiMcp.exportSarif', async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) {
        vscode.window.showWarningMessage('Open an OpenAPI spec or MCP config file to export SARIF.');
        return;
      }
      const cfg = readConfig();
      const relPath = vscode.workspace.asRelativePath(editor.document.uri, false);
      const report = auditDocumentContent(editor.document.getText(), relPath, getKernel(), cfg);
      const sarif = toSarif([report]);
      const doc = await vscode.workspace.openTextDocument({
        language: 'json',
        content: JSON.stringify(sarif, null, 2),
      });
      await vscode.window.showTextDocument(doc, vscode.ViewColumn.Beside);
    }),
    vscode.commands.registerCommand('neuramanceOpenApiMcp.probeRemote', async () => {
      const rawUrl = await vscode.window.showInputBox({
        prompt: 'Enter live OpenAPI JSON/YAML or MCP JSON URL to audit locally',
        value: 'https://accesstag.neuramance.com/openapi.json',
      });
      if (!rawUrl) {
        return;
      }
      const cfg = readConfig();
      try {
        const res = await probeRemoteOpenApiOrMcp(rawUrl.trim(), getKernel(), cfg);
        showReportPanel(res.report, cfg);
      } catch (err) {
        vscode.window.showErrorMessage(`Remote audit failed: ${String(err.message || err)}`);
      }
    }),
    vscode.commands.registerCommand('neuramanceOpenApiMcp.openUpgrade', async () => {
      const cfg = readConfig();
      await vscode.env.openExternal(vscode.Uri.parse(cfg.upgradeUrl));
    })
  );
}

function deactivate() {
  cachedKernel = null;
}

module.exports = {
  activate,
  deactivate,
};
