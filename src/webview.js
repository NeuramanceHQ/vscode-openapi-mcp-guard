const crypto = require('node:crypto');

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderAuditHtml(report, upgradeUrl) {
  const nonce = crypto.randomBytes(16).toString('hex');
  const decision = String(report.policy && report.policy.decision ? report.policy.decision : 'UNKNOWN');
  const score = Number(report.policy && typeof report.policy.score === 'number' ? report.policy.score : 0);
  const grade = String(report.policy && report.policy.grade ? report.policy.grade : 'N/A');
  const reason = String(report.policy && report.policy.reason ? report.policy.reason : '');
  const badgeClass = decision === 'PASS' ? 'pass' : 'fail';
  const findings = Array.isArray(report.findings) ? report.findings : [];
  const endpoints = Array.isArray(report.endpoints) ? report.endpoints : [];

  const metaHtml = report.openApiMeta
    ? `<div class="meta"><strong>OpenAPI ${escapeHtml(report.openApiMeta.specVersion)}</strong> · ${escapeHtml(report.openApiMeta.title)} v${escapeHtml(report.openApiMeta.apiVersion)} · ${report.openApiMeta.endpointCount} endpoints · ${report.openApiMeta.securitySchemeCount} security schemes</div>`
    : `<div class="meta"><strong>MCP / Agent Security Audit</strong> · Tools: ${report.mcpStats ? report.mcpStats.toolsCount : 0} · Est. Schema Tokens: ${report.mcpStats ? report.mcpStats.totalSchemaTokens : 0}</div>`;

  const findingRows = findings.length === 0
    ? '<tr><td colspan="4" class="empty">Zero security or contract violations detected.</td></tr>'
    : findings.map((f) => `<tr><td><span class="sev ${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span></td><td><code>${escapeHtml(f.id)}</code></td><td>${escapeHtml(f.file)}:${Number(f.line) || 1}</td><td>${escapeHtml(f.message)}</td></tr>`).join('');

  const endpointRows = endpoints.length === 0
    ? ''
    : `<h2>OpenAPI Endpoints (${endpoints.length})</h2>
    <table>
      <thead><tr><th>Method</th><th>Path</th><th>Auth</th><th>Summary</th><th>Snippets</th></tr></thead>
      <tbody>${endpoints.map((ep, idx) => `<tr>
        <td><span class="method ${escapeHtml(ep.method.toLowerCase())}">${escapeHtml(ep.method)}</span></td>
        <td><code>${escapeHtml(ep.path)}</code></td>
        <td>${ep.authenticated ? '<span class="auth-yes">Auth</span>' : '<span class="auth-no">Public</span>'}</td>
        <td>${escapeHtml(ep.summary)}</td>
        <td><button data-copy="curl" data-idx="${idx}">Copy cURL</button> <button data-copy="http" data-idx="${idx}">Copy .http</button></td>
      </tr>`).join('')}</tbody>
    </table>`;

  const snippetsJson = JSON.stringify(endpoints.map((ep) => ({ curl: ep.curl, http: ep.http }))).replace(/</g, '\\u003c');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Neuramance OpenAPI & MCP Security Guard</title>
  <style>
    body { font-family: var(--vscode-font-family, sans-serif); color: var(--vscode-foreground, #e2e8f0); background: var(--vscode-editor-background, #0f172a); padding: 16px; line-height: 1.45; }
    .hdr { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; margin-bottom: 12px; }
    .badge { padding: 4px 10px; border-radius: 4px; font-weight: 700; font-size: 13px; }
    .badge.pass { background: #065f46; color: #d1fae5; }
    .badge.fail { background: #7f1d1d; color: #fee2e2; }
    .meta { font-size: 13px; opacity: 0.9; margin-bottom: 14px; }
    .kmeta { font-size: 12px; opacity: 0.75; margin-bottom: 14px; }
    table { width: 100%; border-collapse: collapse; margin-bottom: 20px; font-size: 13px; }
    th, td { border-bottom: 1px solid rgba(148,163,184,0.22); text-align: left; padding: 7px 8px; vertical-align: top; }
    .sev.error { color: #fca5a5; font-weight: 700; }
    .sev.warning { color: #fcd34d; font-weight: 700; }
    .method { font-weight: 700; padding: 2px 6px; border-radius: 3px; font-size: 11px; }
    .method.get { background: #1e3a8a; color: #dbeafe; }
    .method.post { background: #065f46; color: #d1fae5; }
    .method.put, .method.patch { background: #78350f; color: #fef3c7; }
    .method.delete { background: #7f1d1d; color: #fee2e2; }
    .auth-yes { color: #6ee7b7; }
    .auth-no { color: #fca5a5; }
    button { background: #1e293b; color: #e2e8f0; border: 1px solid #475569; border-radius: 3px; padding: 3px 8px; cursor: pointer; font-size: 12px; }
    button:hover { background: #334155; }
    .footer { margin-top: 16px; font-size: 12px; opacity: 0.8; }
    .empty { opacity: 0.75; font-style: italic; }
  </style>
</head>
<body>
  <div class="hdr">
    <span class="badge ${badgeClass}">${escapeHtml(decision)} (${escapeHtml(grade)})</span>
    <strong>${escapeHtml(report.file)}</strong>
    <span>Score: ${score}/100</span>
    <span>${escapeHtml(reason)}</span>
  </div>
  ${metaHtml}
  <div class="kmeta">Formal Kernel: <code>mcp_sec_kernel.wasm</code> (${report.kernel.sizeBytes} B, ${report.kernel.importCount} imports, SHA-256 <code>${escapeHtml(report.kernel.sha256.slice(0, 16))}...</code>) · Zero Login · 100% Local</div>
  <h2>Security & Contract Findings (${findings.length})</h2>
  <table>
    <thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Details</th></tr></thead>
    <tbody>${findingRows}</tbody>
  </table>
  ${endpointRows}
  <div class="footer">Need Multi-Spec Breaking-Change Diff, CI SARIF Gates &amp; Compliance Receipts? <button id="upgradeBtn">Unlock Pro ($19 Pass)</button> <button id="activateBtn">Activate License Key</button></div>
  <script nonce="${nonce}">
    const vscode = acquireVsCodeApi();
    const snippets = ${snippetsJson};
    document.querySelectorAll('button[data-copy]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.getAttribute('data-idx'));
        const kind = btn.getAttribute('data-copy');
        if (snippets[idx] && snippets[idx][kind]) {
          vscode.postMessage({ type: 'copy', text: snippets[idx][kind] });
        }
      });
    });
    const up = document.getElementById('upgradeBtn');
    if (up) {
      up.addEventListener('click', () => vscode.postMessage({ type: 'upgrade', url: ${JSON.stringify(upgradeUrl || 'https://verify.neuramance.com/go/pass')} }));
    }
    const act = document.getElementById('activateBtn');
    if (act) {
      act.addEventListener('click', () => vscode.postMessage({ type: 'activateLicense' }));
    }
  </script>
</body>
</html>`;
}

module.exports = {
  escapeHtml,
  renderAuditHtml,
};
