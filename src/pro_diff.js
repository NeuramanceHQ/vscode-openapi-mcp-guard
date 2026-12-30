'use strict';

const crypto = require('node:crypto');
const { auditDocumentContent } = require('./openapi_analyzer');

function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalJson).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') + '}';
}

function sha256Hex(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function extractMcpToolMap(text) {
  const out = new Map();
  try {
    const obj = JSON.parse(text);
    const tools = Array.isArray(obj && obj.tools) ? obj.tools : [];
    for (const t of tools) {
      if (t && typeof t.name === 'string') {
        const req = Array.isArray(t.inputSchema && t.inputSchema.required) ? t.inputSchema.required : [];
        out.set(t.name, { name: t.name, required: new Set(req.map(String)) });
      }
    }
  } catch {
  }
  return out;
}

function diffOpenApiOrMcp(baseText, baseFile, headText, headFile, kernel, cfg = {}) {
  const baseReport = auditDocumentContent(baseText, baseFile, kernel, cfg);
  const headReport = auditDocumentContent(headText, headFile, kernel, cfg);
  const breakingChanges = [];

  const baseEndpoints = new Map();
  for (const ep of baseReport.endpoints || []) {
    baseEndpoints.set(`${ep.method} ${ep.path}`, ep);
  }
  const headEndpoints = new Map();
  for (const ep of headReport.endpoints || []) {
    headEndpoints.set(`${ep.method} ${ep.path}`, ep);
  }

  for (const [key, baseEp] of baseEndpoints.entries()) {
    const headEp = headEndpoints.get(key);
    if (!headEp) {
      breakingChanges.push({
        id: 'DIFF-BREAKING-ENDPOINT-REMOVED',
        severity: 'error',
        file: headFile,
        line: 1,
        message: `Breaking change: endpoint ${key} removed in ${headFile}`
      });
    } else if (baseEp.authenticated && !headEp.authenticated) {
      breakingChanges.push({
        id: 'DIFF-SECURITY-AUTH-REMOVED',
        severity: 'error',
        file: headFile,
        line: 1,
        message: `Security regression: authentication removed from endpoint ${key}`
      });
    }
  }

  const baseTools = extractMcpToolMap(baseText);
  const headTools = extractMcpToolMap(headText);
  for (const [toolName, baseTool] of baseTools.entries()) {
    const headTool = headTools.get(toolName);
    if (!headTool) {
      breakingChanges.push({
        id: 'DIFF-BREAKING-MCP-TOOL-REMOVED',
        severity: 'error',
        file: headFile,
        line: 1,
        message: `Breaking change: MCP tool "${toolName}" removed in ${headFile}`
      });
    } else {
      for (const reqField of headTool.required) {
        if (!baseTool.required.has(reqField)) {
          breakingChanges.push({
            id: 'DIFF-BREAKING-MCP-REQUIRED-PARAM',
            severity: 'error',
            file: headFile,
            line: 1,
            message: `Breaking change: MCP tool "${toolName}" added new required parameter "${reqField}"`
          });
        }
      }
    }
  }

  const baseFindingKeys = new Set((baseReport.findings || []).map((f) => `${f.id}|${f.message}`));
  const newSecurityFindings = (headReport.findings || []).filter((f) => !baseFindingKeys.has(`${f.id}|${f.message}`));
  for (const nf of newSecurityFindings) {
    breakingChanges.push({
      id: `DIFF-NEW-${nf.id}`,
      severity: nf.severity || 'error',
      file: headFile,
      line: Number(nf.line) || 1,
      message: `New security finding in ${headFile}: [${nf.id}] ${nf.message}`
    });
  }

  const diffPolicy = kernel.evaluate(
    {
      poison: breakingChanges.filter((b) => b.id.includes('POISON') || b.id.includes('BREAKING')).length,
      secrets: breakingChanges.filter((b) => b.id.includes('SECRET')).length,
      dangerousExec: breakingChanges.filter((b) => b.id.includes('AUTH') || b.id.includes('EXEC')).length,
      tokenBloat: breakingChanges.filter((b) => b.severity === 'warning').length
    },
    {
      maxPoison: cfg.maxPoison ?? 0,
      maxSecrets: cfg.maxSecrets ?? 0,
      maxDangerousExec: cfg.maxDangerousExec ?? 0,
      maxTokenBloat: cfg.maxTokenBloat ?? 5
    }
  );

  const payload = {
    baseFile,
    headFile,
    baseEndpointCount: baseEndpoints.size,
    headEndpointCount: headEndpoints.size,
    breakingCount: breakingChanges.length,
    breakingChanges,
    policy: diffPolicy,
    kernelSha256: kernel.sha256
  };
  return {
    ...payload,
    receiptSha256: sha256Hex(canonicalJson(payload)),
    baseReport,
    headReport
  };
}

function buildDiffMarkdown(diff, entitlement) {
  const lines = [
    '# Neuramance OpenAPI & MCP Guard Pro — Multi-Spec Breaking-Change Diff',
    '',
    `- **Decision:** ${diff.policy.decision} (${diff.policy.score}/100, Grade ${diff.policy.grade})`,
    `- **Base Spec:** \`${diff.baseFile}\` (${diff.baseEndpointCount} endpoints)`,
    `- **Head Spec:** \`${diff.headFile}\` (${diff.headEndpointCount} endpoints)`,
    `- **Breaking / Security Regressions:** ${diff.breakingCount}`,
    `- **Wasm64 Policy Kernel SHA-256:** \`${diff.kernelSha256}\` (0 imports, \`%default total\`)`,
    `- **Entitlement Kernel SHA-256:** \`${entitlement.kernelMeta.sha256}\` (tier: \`${entitlement.tier}\`)`,
    `- **Receipt SHA-256:** \`${diff.receiptSha256}\``,
    ''
  ];
  if (diff.breakingChanges.length === 0) {
    lines.push('Zero breaking changes or new security regressions detected.');
  } else {
    lines.push('| Severity | Rule | File | Detail |', '| --- | --- | --- | --- |');
    for (const c of diff.breakingChanges) {
      lines.push(`| ${c.severity.toUpperCase()} | \`${c.id}\` | \`${c.file}:${c.line}\` | ${c.message} |`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

function buildDiffSarif(diff, entitlement) {
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Neuramance OpenAPI & MCP Guard Pro',
            version: '1.1.0',
            informationUri: 'https://verify.neuramance.com'
          }
        },
        properties: {
          receiptSha256: diff.receiptSha256,
          mcpSecKernelSha256: diff.kernelSha256,
          entitlementKernelSha256: entitlement.kernelMeta.sha256,
          decision: diff.policy.decision
        },
        results: diff.breakingChanges.map((c) => ({
          ruleId: c.id,
          level: c.severity === 'warning' ? 'warning' : 'error',
          message: { text: c.message },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri: c.file },
                region: { startLine: Math.max(1, Number(c.line) || 1) }
              }
            }
          ]
        }))
      }
    ]
  };
}

function buildOpenApiCiWorkflow(cfg = {}) {
  return [
    'name: Neuramance OpenAPI & MCP Security Gate',
    'on:',
    '  push:',
    '    branches: [main]',
    '  pull_request:',
    'permissions:',
    '  contents: read',
    '  security-events: write',
    'jobs:',
    '  openapi-mcp-guard:',
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - name: Run Neuramance MCP & OpenAPI Wasm64 Gate',
    '        uses: NeuramanceHQ/mcp-agent-security-audit-action@v1',
    '        with:',
    `          max-poison: "${cfg.maxPoison ?? 0}"`,
    `          max-secrets: "${cfg.maxSecrets ?? 0}"`,
    `          max-dangerous-exec: "${cfg.maxDangerousExec ?? 0}"`,
    `          max-token-bloat: "${cfg.maxTokenBloat ?? 5}"`,
    '          sarif-out: openapi-mcp-diff.sarif.json',
    '      - name: Upload SARIF',
    "        if: always() && hashFiles('openapi-mcp-diff.sarif.json') != ''",
    '        uses: github/codeql-action/upload-sarif@v3',
    '        with:',
    '          sarif_file: openapi-mcp-diff.sarif.json',
    ''
  ].join('\n');
}

module.exports = {
  diffOpenApiOrMcp,
  buildDiffMarkdown,
  buildDiffSarif,
  buildOpenApiCiWorkflow
};
