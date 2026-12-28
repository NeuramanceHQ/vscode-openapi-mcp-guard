const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const DEFAULT_WASM_PATH = path.resolve(__dirname, '..', 'wasm', 'mcp_sec_kernel.wasm');

class McpSecWasmKernel {
  constructor(wasmPath = DEFAULT_WASM_PATH) {
    const bytes = fs.readFileSync(wasmPath);
    this.wasmPath = wasmPath;
    this.sha256 = crypto.createHash('sha256').update(bytes).digest('hex');
    this.sizeBytes = bytes.length;
    const mod = new WebAssembly.Module(bytes);
    const imports = WebAssembly.Module.imports(mod);
    if (imports.length !== 0) {
      throw new Error(`Expected 0 Wasm imports, got ${imports.length}`);
    }
    this.importCount = imports.length;
    const sections = WebAssembly.Module.customSections(mod, 'idris2ts');
    this.idrcSectionBytes = sections.length > 0 ? sections[0].byteLength : 0;
    this.exports = new WebAssembly.Instance(mod).exports;
    this.utf8 = new TextDecoder('utf-8', { fatal: true });
  }

  evaluate(counts, limits) {
    const vals = [
      (counts.poison || 0) >>> 0,
      (counts.secrets || 0) >>> 0,
      (counts.dangerousExec || 0) >>> 0,
      (counts.tokenBloat || 0) >>> 0,
      (limits.maxPoison ?? 0) >>> 0,
      (limits.maxSecrets ?? 0) >>> 0,
      (limits.maxDangerousExec ?? 0) >>> 0,
      (limits.maxTokenBloat ?? 5) >>> 0,
    ];
    const buf = new ArrayBuffer(32);
    const view = new DataView(buf);
    for (let i = 0; i < vals.length; i += 1) {
      view.setUint32(i * 4, vals[i], true);
    }
    const payload = new Uint8Array(buf);
    const handle = this.exports.begin(0, BigInt(payload.length));
    if (handle < 0) {
      throw new Error(`Wasm begin failed: ${handle}`);
    }
    const inputPtr = this.exports.input(handle);
    new Uint8Array(this.exports.memory.buffer, Number(inputPtr), payload.length).set(payload);
    const rc = this.exports.run(handle);
    if (rc !== 0) {
      this.exports.end(handle);
      throw new Error(`Wasm run failed: ${rc}`);
    }
    const outputPtr = this.exports.output(handle);
    const outputLen = this.exports.length(handle);
    const raw = new Uint8Array(this.exports.memory.buffer, Number(outputPtr), Number(outputLen)).slice();
    this.exports.end(handle);
    const strLen = new DataView(raw.buffer, raw.byteOffset, raw.byteLength).getUint32(0, true);
    return JSON.parse(this.utf8.decode(raw.subarray(4, 4 + strLen)));
  }

  memoryPages() {
    return Number(this.exports.memory.grow(0n));
  }
}

module.exports = {
  DEFAULT_WASM_PATH,
  McpSecWasmKernel,
};
