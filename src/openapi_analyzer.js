const path = require('node:path');
const { SECRET_PATTERNS, isMcpCandidate, lineNumberAt, findLineForNeedle, scanMcpContent } = require('./mcp_scanner');

const HTTP_METHODS = new Set(['get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace']);
const MUTATING_METHODS = new Set(['post', 'put', 'patch', 'delete']);
const LOOPBACK_RE = /^http:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?:[:/]|$)/i;

function parseYamlScalar(raw) {
  const s = raw.trim();
  if (s === '' || s === 'null' || s === '~') {
    return null;
  }
  if (s === 'true') {
    return true;
  }
  if (s === 'false') {
    return false;
  }
  if (s === '[]') {
    return [];
  }
  if (s === '{}') {
    return {};
  }
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'"))) {
    return s.slice(1, -1);
  }
  if (/^-?\d+(?:\.\d+)?$/.test(s)) {
    return Number(s);
  }
  return s;
}

function stripYamlComment(line) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && line[i - 1] !== '\\') {
      inDouble = !inDouble;
    } else if (ch === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
      return line.slice(0, i);
    }
  }
  return line;
}

function splitYamlKeyValue(trimmed) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < trimmed.length; i += 1) {
    const ch = trimmed[i];
    if (ch === "'" && !inDouble) {
      inSingle = !inSingle;
    } else if (ch === '"' && !inSingle && trimmed[i - 1] !== '\\') {
      inDouble = !inDouble;
    } else if (ch === ':' && !inSingle && !inDouble && (i + 1 === trimmed.length || trimmed[i + 1] === ' ')) {
      const rawKey = trimmed.slice(0, i).trim();
      const key = ((rawKey.startsWith('"') && rawKey.endsWith('"')) || (rawKey.startsWith("'") && rawKey.endsWith("'")))
        ? rawKey.slice(1, -1)
        : rawKey;
      const val = trimmed.slice(i + 1).trim();
      return { key, val };
    }
  }
  return null;
}

function parseSimpleYaml(text) {
  const rawLines = text.split(/\r?\n/);
  const tokens = [];
  for (let idx = 0; idx < rawLines.length; idx += 1) {
    const cleaned = stripYamlComment(rawLines[idx]).replace(/\s+$/, '');
    if (!cleaned.trim() || cleaned.trim() === '---' || cleaned.trim() === '...') {
      continue;
    }
    const indent = cleaned.length - cleaned.trimStart().length;
    tokens.push({ indent, trimmed: cleaned.trimStart(), line: idx + 1 });
  }

  let cursor = 0;

  function parseBlock(minIndent) {
    if (cursor >= tokens.length || tokens[cursor].indent < minIndent) {
      return null;
    }
    if (tokens[cursor].trimmed.startsWith('- ') || tokens[cursor].trimmed === '-') {
      return parseSequence(tokens[cursor].indent);
    }
    return parseMapping(tokens[cursor].indent);
  }

  function parseSequence(seqIndent) {
    const arr = [];
    while (cursor < tokens.length && tokens[cursor].indent === seqIndent && (tokens[cursor].trimmed.startsWith('- ') || tokens[cursor].trimmed === '-')) {
      const rest = tokens[cursor].trimmed === '-' ? '' : tokens[cursor].trimmed.slice(2).trim();
      cursor += 1;
      if (!rest) {
        arr.push(cursor < tokens.length && tokens[cursor].indent > seqIndent ? parseBlock(tokens[cursor].indent) : null);
        continue;
      }
      const kv = splitYamlKeyValue(rest);
      if (!kv) {
        arr.push(parseYamlScalar(rest));
        continue;
      }
      const itemObj = {};
      if (kv.val === '') {
        itemObj[kv.key] = cursor < tokens.length && tokens[cursor].indent > seqIndent ? parseBlock(tokens[cursor].indent) : null;
      } else {
        itemObj[kv.key] = parseYamlScalar(kv.val);
      }
      while (cursor < tokens.length && tokens[cursor].indent > seqIndent) {
        const subKv = splitYamlKeyValue(tokens[cursor].trimmed);
        if (!subKv) {
          cursor += 1;
          continue;
        }
        const subIndent = tokens[cursor].indent;
        cursor += 1;
        if (subKv.val === '') {
          itemObj[subKv.key] = cursor < tokens.length && tokens[cursor].indent > subIndent ? parseBlock(tokens[cursor].indent) : null;
        } else {
          itemObj[subKv.key] = parseYamlScalar(subKv.val);
        }
      }
      arr.push(itemObj);
    }
    return arr;
  }

  function parseMapping(mapIndent) {
    const obj = {};
    while (cursor < tokens.length && tokens[cursor].indent === mapIndent) {
      const tok = tokens[cursor];
      if (tok.trimmed.startsWith('- ') || tok.trimmed === '-') {
        break;
      }
      const kv = splitYamlKeyValue(tok.trimmed);
      if (!kv) {
        cursor += 1;
        continue;
      }
      cursor += 1;
      if (kv.val === '' || kv.val === '|' || kv.val === '>') {
        if (kv.val === '|' || kv.val === '>') {
          const blockLines = [];
          while (cursor < tokens.length && tokens[cursor].indent > mapIndent) {
            blockLines.push(tokens[cursor].trimmed);
            cursor += 1;
          }
          obj[kv.key] = blockLines.join(kv.val === '|' ? '\n' : ' ');
        } else {
          obj[kv.key] = cursor < tokens.length && tokens[cursor].indent > mapIndent ? parseBlock(tokens[cursor].indent) : null;
        }
      } else {
        obj[kv.key] = parseYamlScalar(kv.val);
      }
    }
    return obj;
  }

  return parseBlock(0);
}

function isOpenApiCandidate(relPath, content) {
  const base = path.basename(relPath).toLowerCase();
  if (/(?:^|[-_.])(?:openapi|swagger)(?:[-_.]|\b).*\.(?:json|ya?ml)$/.test(base)) {
    return true;
  }
  if (base.endsWith('.json') || base.endsWith('.yaml') || base.endsWith('.yml')) {
    return /["']?(?:openapi|swagger)["']?\s*:\s*["']?[23]\./.test(content);
  }
  return false;
}

function parseOpenApiDocument(text, relPath) {
  const trimmed = text.trim();
  if (!trimmed) {
    return null;
  }
  if (trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed);
    return parsed && typeof parsed === 'object' ? parsed : null;
  }
  if (/\.(?:ya?ml)$/i.test(relPath) || /^(?:openapi|swagger)\s*:/m.test(trimmed)) {
    const parsed = parseSimpleYaml(trimmed);
    return parsed && typeof parsed === 'object' ? parsed : null;
  }
  return null;
}

function extractServers(doc) {
  if (Array.isArray(doc.servers) && doc.servers.length > 0) {
    return doc.servers
      .filter((s) => s && typeof s.url === 'string')
      .map((s) => s.url.trim());
  }
  if (typeof doc.host === 'string' && doc.host.trim()) {
    const schemes = Array.isArray(doc.schemes) && doc.schemes.length > 0 ? doc.schemes : ['https'];
    const basePath = typeof doc.basePath === 'string' ? doc.basePath : '';
    return schemes.map((sc) => `${sc}://${doc.host.trim()}${basePath}`);
  }
  return [];
}

function extractSecuritySchemes(doc) {
  if (doc.components && typeof doc.components === 'object' && doc.components.securitySchemes && typeof doc.components.securitySchemes === 'object') {
    return doc.components.securitySchemes;
  }
  if (doc.securityDefinitions && typeof doc.securityDefinitions === 'object') {
    return doc.securityDefinitions;
  }
  return {};
}

function buildEndpointSnippets(baseUrl, method, routePath, requiresAuth) {
  const cleanBase = (baseUrl || 'https://api.example.com').replace(/\/+$/, '');
  const fullUrl = `${cleanBase}${routePath.startsWith('/') ? routePath : `/${routePath}`}`;
  const upper = method.toUpperCase();
  const hasBody = MUTATING_METHODS.has(method.toLowerCase());
  const curlParts = [`curl -sS -X ${upper} "${fullUrl}"`];
  const httpLines = [`${upper} ${fullUrl}`];
  if (requiresAuth) {
    curlParts.push('-H "Authorization: Bearer ${API_TOKEN}"');
    httpLines.push('Authorization: Bearer {{API_TOKEN}}');
  }
  if (hasBody) {
    curlParts.push('-H "Content-Type: application/json"');
    curlParts.push("-d '{}'");
    httpLines.push('Content-Type: application/json', '', '{}');
  }
  return {
    curl: curlParts.join(' \\\n  '),
    http: httpLines.join('\n'),
  };
}

function analyzeOpenApiContent(content, relPath) {
  const findings = [];
  const endpoints = [];
  let doc;
  try {
    doc = parseOpenApiDocument(content, relPath);
  } catch (err) {
    return {
      isOpenApi: false,
      parseError: String(err.message || err),
      meta: null,
      endpoints: [],
      findings: [{
        id: 'OAPI-CONTRACT-PARSE-ERROR',
        category: 'tokenBloat',
        severity: 'error',
        file: relPath,
        line: 1,
        message: `Failed to parse OpenAPI document: ${String(err.message || err)}`,
      }],
    };
  }

  if (!doc || (!doc.openapi && !doc.swagger)) {
    return { isOpenApi: false, parseError: null, meta: null, endpoints: [], findings: [] };
  }

  const version = String(doc.openapi || doc.swagger);
  const title = doc.info && doc.info.title ? String(doc.info.title) : path.basename(relPath);
  const apiVersion = doc.info && doc.info.version ? String(doc.info.version) : '0.0.0';
  const servers = extractServers(doc);
  const baseUrl = servers[0] || 'https://api.example.com';
  const securitySchemes = extractSecuritySchemes(doc);
  const hasGlobalSecurity = Array.isArray(doc.security) && doc.security.length > 0;

  for (const url of servers) {
    if (/^http:\/\//i.test(url) && !LOOPBACK_RE.test(url)) {
      findings.push({
        id: 'OAPI-SEC-HTTP-SERVER',
        category: 'dangerousExec',
        severity: 'error',
        file: relPath,
        line: findLineForNeedle(content, url),
        message: `OpenAPI server URL "${url}" uses unencrypted plaintext http:// transport.`,
      });
    }
    if (/\{(?:host|domain|url|target)\}/i.test(url)) {
      findings.push({
        id: 'OAPI-SEC-WILDCARD-SERVER',
        category: 'dangerousExec',
        severity: 'error',
        file: relPath,
        line: findLineForNeedle(content, url),
        message: `OpenAPI server URL "${url}" exposes unconstrained host/url template variable (SSRF risk).`,
      });
    }
  }

  for (const [schemeName, scheme] of Object.entries(securitySchemes)) {
    if (!scheme || typeof scheme !== 'object') {
      continue;
    }
    const type = String(scheme.type || '').toLowerCase();
    const httpScheme = String(scheme.scheme || '').toLowerCase();
    const loc = String(scheme.in || '').toLowerCase();
    if (type === 'apikey' && loc === 'query') {
      findings.push({
        id: 'OAPI-SEC-QUERY-SECRET',
        category: 'secrets',
        severity: 'error',
        file: relPath,
        line: findLineForNeedle(content, schemeName),
        message: `Security scheme "${schemeName}" passes API key in URL query string (leaks into access logs and Referer headers).`,
      });
    }
    if ((type === 'http' && httpScheme === 'basic') || type === 'basic') {
      findings.push({
        id: 'OAPI-SEC-BASIC-AUTH',
        category: 'dangerousExec',
        severity: 'warning',
        file: relPath,
        line: findLineForNeedle(content, schemeName),
        message: `Security scheme "${schemeName}" uses HTTP Basic auth; prefer scoped Bearer/OAuth2 or signed API tokens.`,
      });
    }
  }

  for (const pat of SECRET_PATTERNS) {
    const m = pat.re.exec(content);
    if (m) {
      findings.push({
        id: `OAPI-${pat.id.replace(/^MCP-/, '')}`,
        category: 'secrets',
        severity: 'error',
        file: relPath,
        line: lineNumberAt(content, m.index),
        message: `OpenAPI spec contains hardcoded credential: ${pat.msg}`,
      });
    }
  }

  const paths = doc.paths && typeof doc.paths === 'object' ? doc.paths : {};
  let unauthMutatingCount = 0;

  for (const [routePath, pathItem] of Object.entries(paths)) {
    if (!pathItem || typeof pathItem !== 'object') {
      continue;
    }
    for (const [methodKey, op] of Object.entries(pathItem)) {
      const method = methodKey.toLowerCase();
      if (!HTTP_METHODS.has(method) || !op || typeof op !== 'object') {
        continue;
      }
      const line = findLineForNeedle(content, routePath);
      const explicitEmptyAuth = Array.isArray(op.security) && op.security.length === 0;
      const opHasAuth = Array.isArray(op.security) && op.security.length > 0;
      const effectiveAuth = opHasAuth || (!explicitEmptyAuth && hasGlobalSecurity);
      const isPublicAllowlisted = /(?:^\/(?:health|ready|live|metrics|version|openapi|docs|pricing|webhook|checkout|login|register|signup|token|auth)\b)/i.test(routePath);

      if (MUTATING_METHODS.has(method) && !effectiveAuth && !isPublicAllowlisted) {
        unauthMutatingCount += 1;
        findings.push({
          id: 'OAPI-SEC-UNAUTH-MUTATION',
          category: 'dangerousExec',
          severity: 'error',
          file: relPath,
          line,
          message: `Mutating endpoint ${method.toUpperCase()} ${routePath} defines no security requirement (OWASP API2/API5 risk).`,
        });
      }

      if (!op.responses || typeof op.responses !== 'object' || Object.keys(op.responses).length === 0) {
        findings.push({
          id: 'OAPI-CONTRACT-MISSING-RESPONSES',
          category: 'tokenBloat',
          severity: 'warning',
          file: relPath,
          line,
          message: `Endpoint ${method.toUpperCase()} ${routePath} omits required "responses" definition.`,
        });
      }

      const snippets = buildEndpointSnippets(baseUrl, method, routePath, effectiveAuth);
      endpoints.push({
        method: method.toUpperCase(),
        path: routePath,
        summary: String(op.summary || op.operationId || ''),
        operationId: String(op.operationId || ''),
        authenticated: effectiveAuth,
        line,
        curl: snippets.curl,
        http: snippets.http,
      });
    }
  }

  return {
    isOpenApi: true,
    parseError: null,
    meta: {
      specVersion: version,
      title,
      apiVersion,
      servers,
      securitySchemeCount: Object.keys(securitySchemes).length,
      endpointCount: endpoints.length,
      unauthMutatingCount,
    },
    endpoints,
    findings,
  };
}

function summarizeCounts(findings) {
  const counts = { poison: 0, secrets: 0, dangerousExec: 0, tokenBloat: 0 };
  for (const f of findings) {
    if (Object.prototype.hasOwnProperty.call(counts, f.category)) {
      counts[f.category] += 1;
    }
  }
  return counts;
}

function auditDocumentContent(content, relPath, kernel, opts = {}) {
  const findings = [];
  let endpoints = [];
  let openApiMeta = null;
  let mcpStats = { totalSchemaTokens: 0, toolsCount: 0 };
  const modes = [];

  if (isOpenApiCandidate(relPath, content)) {
    const oapi = analyzeOpenApiContent(content, relPath);
    if (oapi.isOpenApi || oapi.parseError) {
      modes.push('openapi');
      openApiMeta = oapi.meta;
      endpoints = oapi.endpoints;
      findings.push(...oapi.findings);
    }
  }

  if (isMcpCandidate(relPath, content.slice(0, 4096)) || modes.length === 0) {
    const mcp = scanMcpContent(content, relPath, opts);
    if (mcp.findings.length > 0 || mcp.toolsCount > 0 || isMcpCandidate(relPath, content.slice(0, 4096))) {
      modes.push('mcp');
      mcpStats = { totalSchemaTokens: mcp.totalSchemaTokens, toolsCount: mcp.toolsCount };
      const existing = new Set(findings.map((f) => `${f.id}:${f.line}:${f.message}`));
      for (const f of mcp.findings) {
        const key = `${f.id}:${f.line}:${f.message}`;
        if (!existing.has(key)) {
          existing.add(key);
          findings.push(f);
        }
      }
    }
  }

  const counts = summarizeCounts(findings);
  const limits = {
    maxPoison: opts.maxPoison ?? 0,
    maxSecrets: opts.maxSecrets ?? 0,
    maxDangerousExec: opts.maxDangerousExec ?? 0,
    maxTokenBloat: opts.maxTokenBloat ?? 5,
  };
  const policy = kernel.evaluate(counts, limits);

  return {
    file: relPath,
    modes,
    openApiMeta,
    mcpStats,
    endpoints,
    findings,
    counts,
    limits,
    policy,
    kernel: {
      sha256: kernel.sha256,
      sizeBytes: kernel.sizeBytes,
      importCount: kernel.importCount,
    },
  };
}

function toSarif(reports) {
  const list = Array.isArray(reports) ? reports : [reports];
  const rulesMap = new Map();
  const results = [];

  for (const rep of list) {
    for (const f of rep.findings || []) {
      if (!rulesMap.has(f.id)) {
        rulesMap.set(f.id, {
          id: f.id,
          shortDescription: { text: f.message },
          defaultConfiguration: { level: f.severity === 'warning' ? 'warning' : 'error' },
        });
      }
      results.push({
        ruleId: f.id,
        level: f.severity === 'warning' ? 'warning' : 'error',
        message: { text: f.message },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: f.file },
            region: { startLine: Math.max(1, Number(f.line) || 1) },
          },
        }],
      });
    }
  }

  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'Neuramance OpenAPI & MCP Security Guard',
          version: '1.0.0',
          informationUri: 'https://github.com/NeuramanceHQ/vscode-openapi-mcp-guard',
          rules: Array.from(rulesMap.values()),
        },
      },
      results,
    }],
  };
}

async function probeRemoteOpenApiOrMcp(rawUrl, kernel, opts = {}) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL: ${rawUrl}`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported URL protocol: ${parsed.protocol}`);
  }
  const timeoutMs = Math.min(Math.max(Number(opts.timeoutMs) || 10000, 1000), 60000);
  const resp = await fetch(parsed.toString(), {
    method: 'GET',
    headers: { Accept: 'application/json, application/yaml, text/plain;q=0.9' },
    signal: AbortSignal.timeout(timeoutMs),
  });
  const bodyText = await resp.text();
  const relPath = parsed.pathname.endsWith('.yaml') || parsed.pathname.endsWith('.yml')
    ? 'remote-openapi.yaml'
    : 'remote-openapi.json';
  const report = auditDocumentContent(bodyText, relPath, kernel, opts);
  return {
    url: parsed.toString(),
    httpStatus: resp.status,
    contentLength: bodyText.length,
    report,
  };
}

module.exports = {
  parseSimpleYaml,
  isOpenApiCandidate,
  analyzeOpenApiContent,
  summarizeCounts,
  auditDocumentContent,
  toSarif,
  probeRemoteOpenApiOrMcp,
};
