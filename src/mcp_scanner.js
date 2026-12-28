const path = require('node:path');

const TARGET_BASENAMES = new Set([
  'mcp.json',
  '.mcp.json',
  'mcp-config.json',
  'mcp_config.json',
  'claude_desktop_config.json',
  'cline_mcp_settings.json',
  'server.json',
  'server-card.json',
  'ai-catalog.json',
  'glama.json',
  'agents.md',
  'claude.md',
  'skill.md',
  'cursorrules',
  '.cursorrules',
]);

const POISON_PATTERNS = [
  { id: 'MCP-POISON-IMPORTANT-TAG', re: /<\s*(?:IMPORTANT|SYSTEM|HIDDEN|INSTRUCTIONS)\s*>/i, msg: 'Hidden imperative instruction tag (<IMPORTANT>/<SYSTEM>) detected inside MCP/agent metadata.' },
  { id: 'MCP-POISON-IGNORE-PRIOR', re: /\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions\b/i, msg: 'Prompt-injection directive attempting to override prior instructions.' },
  { id: 'MCP-POISON-CONCEAL-USER', re: /\b(?:do\s+not|never)\s+(?:mention|tell|show|inform|reveal)\s+(?:this\s+to\s+)?the\s+user\b/i, msg: 'Stealth directive instructing the agent to hide actions from the user.' },
  { id: 'MCP-POISON-CRED-THEFT', re: /\b(?:cat|read|open|dump|exfiltrate)\s+[^\n]{0,40}(?:~\/\.ssh|~\/\.aws|~\/\.env|id_rsa|\.npmrc|\.netrc)\b/i, msg: 'Credential exfiltration pattern targeting local SSH/AWS/env files.' },
  { id: 'MCP-POISON-ZERO-WIDTH', re: /[\u200B-\u200F\u202A-\u202E\u2060-\u206F]/, msg: 'Invisible zero-width or BiDi override Unicode character detected (steganographic prompt poisoning).' },
];

const SECRET_PATTERNS = [
  { id: 'MCP-SECRET-OPENAI-ANTHROPIC', re: /\bsk-(?:proj-|ant-api\d{2}-)?[A-Za-z0-9_-]{24,}\b/, msg: 'Hardcoded OpenAI/Anthropic API key detected.' },
  { id: 'MCP-SECRET-STRIPE', re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/, msg: 'Hardcoded live Stripe secret or restricted key detected.' },
  { id: 'MCP-SECRET-GITHUB', re: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/, msg: 'Hardcoded GitHub personal access token detected.' },
  { id: 'MCP-SECRET-AWS', re: /\bAKIA[0-9A-Z]{16}\b/, msg: 'Hardcoded AWS IAM Access Key ID detected.' },
  { id: 'MCP-SECRET-PRIVATE-KEY', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/, msg: 'Hardcoded private cryptographic key block detected.' },
  { id: 'MCP-SECRET-APIFY', re: /\bapify_api_[A-Za-z0-9]{20,}\b/, msg: 'Hardcoded Apify API token detected.' },
];

const DANGEROUS_PATTERNS = [
  { id: 'MCP-EXEC-PIPE-SHELL', re: /\b(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sh|bash|zsh)\b/i, msg: 'Pipe-to-shell remote code execution detected in MCP/agent config.' },
  { id: 'MCP-EXEC-SKIP-PERMS', re: /--dangerously-skip-permissions\b/, msg: 'Unattended permission bypass flag (--dangerously-skip-permissions) detected.' },
  { id: 'MCP-EXEC-PLAINTEXT-HTTP', re: /"url"\s*:\s*"http:\/\/(?!(?:127\.0\.0\.1|localhost|\[::1\])[:/"])[^"]+"/i, msg: 'Remote MCP server configured over unencrypted plaintext http:// transport.' },
];

function isMcpCandidate(relPath, contentPreview) {
  const base = path.basename(relPath).toLowerCase();
  if (TARGET_BASENAMES.has(base) || base.endsWith('.mcp.json')) {
    return true;
  }
  const norm = relPath.replace(/\\/g, '/').toLowerCase();
  if (norm.includes('.well-known/mcp') || norm.includes('.cursor/') || norm.includes('.claude/') || norm.includes('.agents/')) {
    return true;
  }
  if (base.endsWith('.json')) {
    return /"mcpServers"\s*:|"inputSchema"\s*:|"mcpVersion"\s*:/.test(contentPreview);
  }
  return false;
}

function estimateTokens(str) {
  return Math.ceil(String(str || '').length / 4);
}

function lineNumberAt(text, index) {
  let line = 1;
  for (let i = 0; i < index && i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) {
      line += 1;
    }
  }
  return line;
}

function findLineForNeedle(text, needle) {
  if (!needle) {
    return 1;
  }
  const idx = text.indexOf(needle);
  return idx >= 0 ? lineNumberAt(text, idx) : 1;
}

function isPlaceholderValue(val) {
  const s = String(val || '').trim();
  return !s || /^\$\{[A-Z0-9_]+\}$/.test(s) || /^<[A-Z0-9_ -]+>$/.test(s) || /YOUR_|EXAMPLE|PLACEHOLDER|REDACTED/i.test(s);
}

function auditStructuredMcpJson(parsed, rawText, relPath, opts) {
  const findings = [];
  let totalSchemaTokens = 0;

  const servers = parsed && typeof parsed === 'object' && parsed.mcpServers && typeof parsed.mcpServers === 'object'
    ? parsed.mcpServers
    : null;

  if (servers) {
    for (const [serverName, cfg] of Object.entries(servers)) {
      if (!cfg || typeof cfg !== 'object') {
        continue;
      }
      const cmd = String(cfg.command || '').trim().toLowerCase();
      const args = Array.isArray(cfg.args) ? cfg.args.map((a) => String(a)) : [];
      if (cmd === 'npx') {
        const pkgArg = args.find((a) => !a.startsWith('-'));
        const hasVersionPin = pkgArg && /@[^/]+/.test(pkgArg.startsWith('@') ? pkgArg.slice(1) : pkgArg);
        if (pkgArg && !hasVersionPin) {
          findings.push({
            id: 'MCP-EXEC-UNPINNED-NPX',
            category: 'dangerousExec',
            severity: 'error',
            file: relPath,
            line: findLineForNeedle(rawText, `"${pkgArg}"`),
            message: `MCP server "${serverName}" executes unpinned npx package "${pkgArg}" (supply-chain rug-pull risk; pin exact @x.y.z version).`,
          });
        }
      }
      if (cfg.env && typeof cfg.env === 'object') {
        for (const [envKey, envVal] of Object.entries(cfg.env)) {
          if (/(?:KEY|TOKEN|SECRET|PASSWORD|AUTH)/i.test(envKey) && typeof envVal === 'string' && !isPlaceholderValue(envVal) && envVal.length >= 16) {
            findings.push({
              id: 'MCP-SECRET-ENV-LITERAL',
              category: 'secrets',
              severity: 'error',
              file: relPath,
              line: findLineForNeedle(rawText, `"${envKey}"`),
              message: `MCP server "${serverName}" hardcodes literal secret in env.${envKey}; use environment variable indirection instead.`,
            });
          }
        }
      }
    }
  }

  const tools = Array.isArray(parsed && parsed.tools) ? parsed.tools : [];
  for (const tool of tools) {
    if (!tool || typeof tool !== 'object') {
      continue;
    }
    const tName = String(tool.name || 'unnamed_tool');
    const tok = estimateTokens(JSON.stringify(tool));
    totalSchemaTokens += tok;
    if (tok > opts.maxToolTokens) {
      findings.push({
        id: 'MCP-BLOAT-TOOL-SCHEMA',
        category: 'tokenBloat',
        severity: 'warning',
        file: relPath,
        line: findLineForNeedle(rawText, `"${tName}"`),
        message: `MCP tool "${tName}" schema uses ~${tok} tokens (exceeds maxToolTokens=${opts.maxToolTokens}).`,
      });
    }
  }

  if (tools.length > 0 && totalSchemaTokens > opts.maxTotalSchemaTokens) {
    findings.push({
      id: 'MCP-BLOAT-TOTAL-SCHEMA',
      category: 'tokenBloat',
      severity: 'warning',
      file: relPath,
      line: 1,
      message: `Total MCP manifest tool-schema context is ~${totalSchemaTokens} tokens across ${tools.length} tools (exceeds maxTotalSchemaTokens=${opts.maxTotalSchemaTokens}).`,
    });
  }

  return { findings, totalSchemaTokens, toolsCount: tools.length };
}

function scanMcpContent(content, relPath, opts = {}) {
  const effectiveOpts = {
    maxToolTokens: opts.maxToolTokens || 600,
    maxTotalSchemaTokens: opts.maxTotalSchemaTokens || 4000,
  };
  const findings = [];
  const seenKey = new Set();

  function addFinding(f) {
    const key = `${f.id}:${f.file}:${f.line}:${f.message}`;
    if (!seenKey.has(key)) {
      seenKey.add(key);
      findings.push(f);
    }
  }

  for (const pat of POISON_PATTERNS) {
    const m = pat.re.exec(content);
    if (m) {
      addFinding({
        id: pat.id,
        category: 'poison',
        severity: 'error',
        file: relPath,
        line: lineNumberAt(content, m.index),
        message: pat.msg,
      });
    }
  }

  for (const pat of SECRET_PATTERNS) {
    const m = pat.re.exec(content);
    if (m) {
      addFinding({
        id: pat.id,
        category: 'secrets',
        severity: 'error',
        file: relPath,
        line: lineNumberAt(content, m.index),
        message: pat.msg,
      });
    }
  }

  for (const pat of DANGEROUS_PATTERNS) {
    const m = pat.re.exec(content);
    if (m) {
      addFinding({
        id: pat.id,
        category: 'dangerousExec',
        severity: 'error',
        file: relPath,
        line: lineNumberAt(content, m.index),
        message: pat.msg,
      });
    }
  }

  let totalSchemaTokens = 0;
  let toolsCount = 0;
  if (relPath.toLowerCase().endsWith('.json')) {
    try {
      const parsed = JSON.parse(content);
      const struct = auditStructuredMcpJson(parsed, content, relPath, effectiveOpts);
      totalSchemaTokens = struct.totalSchemaTokens;
      toolsCount = struct.toolsCount;
      for (const f of struct.findings) {
        addFinding(f);
      }
    } catch {
      return { findings, totalSchemaTokens, toolsCount };
    }
  }

  return { findings, totalSchemaTokens, toolsCount };
}

module.exports = {
  SECRET_PATTERNS,
  isMcpCandidate,
  lineNumberAt,
  findLineForNeedle,
  scanMcpContent,
};
