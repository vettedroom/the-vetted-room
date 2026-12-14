// Fault-injection harness for the shipped Primus loader.
// Not shipped to production. It runs the REAL dashboard loader slice under
// low-RAM / Slow-3G / MIME / CORS / compile / SDK-bundle failures and prints
// the exact error code, detail and diagnostic snapshot a phone would produce.
import fs from "node:fs";
import vm from "node:vm";

const html = fs.readFileSync(new URL("../app/static/dashboard.html", import.meta.url), "utf8");
const START = "Primus Page Core — mobile zkTLS engine loader";
const marker = html.indexOf(START);
const start = html.lastIndexOf("/*", marker);
// Include loadPageCoreSdk (bundle import) but stop before the proof runners.
const end = html.indexOf("  async function runPageCoreProof(challenge)");
if (start < 0 || end < 0) throw new Error("loader markers not found");
// Make the bundle import injectable without needing VM module hooks.
const slice = html.slice(start, end).replace(
  "import(/* webpackIgnore: true */ target)",
  "__vrDynamicImport(target)"
);

const SRC = "/static/vendor/page-core/";
const wasmBuf = () => {
  const b = new Uint8Array(2 * 1024 * 1024);
  b.set([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  return b.buffer;
};
const headOk = (type) => async (url, init) => {
  if (init && init.method === "HEAD") {
    const served = type === "text/html"
      ? "text/html"
      : (/\.wasm$/.test(url) ? "application/wasm" : "text/javascript");
    return { ok: true, status: 200, headers: { get: (h) => (h === "content-type" ? served : "1000") } };
  }
  return { ok: true, status: 200, headers: { get: () => type }, body: null, arrayBuffer: async () => wasmBuf() };
};

function sandbox(opts = {}) {
  const el = () => ({
    className: "", innerHTML: "", textContent: "",
    classList: { add() {}, remove() {}, toggle() {} },
    setAttribute() {}
  });
  const s = {
    console: { log() {}, error() {}, warn() {} },
    setTimeout, clearTimeout, URL, TextDecoder, TextEncoder,
    Uint8Array, ArrayBuffer, Number, String, Math, Date, JSON, Promise, Error,
    TypeError, SyntaxError, RangeError, RegExp, Object, Array, performance,
    location: { href: "https://thevettedroom.com/dashboard", protocol: "https:", origin: "https://thevettedroom.com", pathname: "/dashboard" },
    navigator: { userAgent: "Mobile-Sim/1.0", hardwareConcurrency: opts.cores || 4, deviceMemory: opts.ram || 2 },
    sessionStorage: {
      store: {},
      getItem(k) { return Object.prototype.hasOwnProperty.call(this.store, k) ? this.store[k] : null; },
      setItem(k, v) { this.store[k] = String(v); }
    },
    document: {
      head: { appendChild(n) { s.__appended.push(n); if (n.onload) setTimeout(() => n.onload(), 0); } },
      getElementById: () => el(), querySelector: () => null,
      createElement: () => ({ style: {}, dataset: {}, setAttribute() {}, remove() {}, addEventListener() {} })
    },
    __appended: [],
    crossOriginIsolated: true, isSecureContext: true,
    SharedArrayBuffer: function () {}, Worker: class {
      constructor() { this.addEventListener = () => {}; }
      terminate() {}
    },
    WebAssembly: opts.streaming === false
      ? { compile: WebAssembly.compile.bind(WebAssembly), instantiate: WebAssembly.instantiate.bind(WebAssembly) }
      : WebAssembly,
    fetch: opts.fetch || headOk("application/wasm"),
    __vrDynamicImport: opts.importBundle || (async () => ({ PrimusPageCoreTLS: function () {} })),
    Module: opts.Module || {},
    setStatus() {}
  };
  s.window = s; s.self = s;
  vm.createContext(s);
  let source = slice;
  if (opts.stallMs) source = source.replace("var PRIMUS_WASM_STALL_MS = 30000;", "var PRIMUS_WASM_STALL_MS = " + opts.stallMs + ";");
  vm.runInContext(source, s, { filename: "dashboard-loader.js" });
  return s;
}

async function scenario(name, run) {
  let out = { name, code: "none", detail: "", snapshot: "", diag: null };
  try {
    const r = await run();
    Object.assign(out, r);
  } catch (e) {
    out.code = (e && e.message) || String(e);
    out.detail = (e && e.primusDetail) || "";
  }
  const line = (x) => String(x || "").replace(/\n/g, " ").slice(0, 220);
  console.log("SCENARIO " + name);
  console.log("  code     " + out.code);
  console.log("  detail   " + line(out.detail));
  console.log("  snapshot " + line(out.snapshot || (out.diag && out.diag.snapshot)));
  console.log("");
  return out;
}

function diagOf(s) {
  try { return JSON.parse(s.sessionStorage.getItem("vr_primus_diag") || "null"); }
  catch (_) { return null; }
}

const results = [];

// 1. Low RAM: streaming compile fails, engine aborts with memory access error.
results.push(await scenario("low_ram_oom", async () => {
  const s = sandbox({ ram: 1, cores: 2 });
  s.installPrimusModule(null);
  s.Module.printErr("RuntimeError: wasm streaming compile failed: Out of memory allocating 64MB");
  s.Module.onAbort("memory access out of bounds");
  try { await s.waitForAlgorithmReady(3000); } catch (e) {
    return { code: e.message, detail: e.primusDetail, snapshot: s.primusSnapshot() };
  }
  return { code: "no-error", snapshot: s.primusSnapshot() };
}));

// 2. Slow 3G with an interrupted body (ArrayBuffer fallback path).
results.push(await scenario("slow3g_connection_drop", async () => {
  const s = sandbox({
    streaming: false,
    fetch: async (url, init) => {
      if (init && init.method === "HEAD") {
        const type = /\.wasm$/.test(url) ? "application/wasm" : "text/javascript";
        return { ok: true, status: 200, headers: { get: (h) => (h === "content-type" ? type : "4000000") } };
      }
      return {
        ok: true, status: 200,
        headers: { get: (h) => (h === "content-length" ? "4000000" : h === "content-encoding" ? "" : "application/wasm") },
        body: { getReader() { let n = 0; return { read: async () => {
          if (n++ === 0) return { done: false, value: new Uint8Array(1024) };
          throw new TypeError("network connection interrupted");
        } }; } }
      };
    }
  });
  try { await s.loadPageCoreRuntime(); } catch (e) {
    return { code: e.message, detail: e.primusDetail, snapshot: s.primusSnapshot() };
  }
  return { code: "no-error" };
}));

// 3. Stream that stops delivering bytes -> watchdog.
results.push(await scenario("slow3g_stalled_last_chunk", async () => {
  const s = sandbox({
    streaming: false, stallMs: 40,
    fetch: async (url, init) => {
      if (init && init.method === "HEAD") {
        const type = /\.wasm$/.test(url) ? "application/wasm" : "text/javascript";
        return { ok: true, status: 200, headers: { get: (h) => (h === "content-type" ? type : "4000000") } };
      }
      const chunk = new Uint8Array(1024);
      return {
        ok: true, status: 200,
        headers: { get: (h) => (h === "content-length" ? "4000000" : h === "content-encoding" ? "" : "application/wasm") },
        body: { getReader() { let n = 0; return {
          read: async () => (n++ === 0 ? { done: false, value: chunk } : new Promise(() => {})),
          cancel: async () => {}
        }; } }
      };
    }
  });
  try { await s.loadPageCoreRuntime(); } catch (e) {
    return { code: e.message, detail: e.primusDetail, snapshot: s.primusSnapshot() };
  }
  return { code: "no-error" };
}));

// 4. MIME error: proxy returns HTML for the wasm.
results.push(await scenario("mime_html_error_page", async () => {
  const s = sandbox({ fetch: headOk("text/html") });
  try { await s.loadPageCoreRuntime(); } catch (e) {
    return { code: e.message, detail: e.primusDetail };
  }
  return { code: "no-error" };
}));

// 5. CORS / network blocked at the fetch layer.
results.push(await scenario("cors_fetch_blocked", async () => {
  const s = sandbox({ fetch: async () => { throw new TypeError("Failed to fetch"); } });
  try { await s.loadPageCoreRuntime(); } catch (e) {
    return { code: e.message, detail: e.primusDetail };
  }
  return { code: "no-error" };
}));

// 6. WebAssembly compile failure reported by the glue.
results.push(await scenario("wasm_compile_failure", async () => {
  const s = sandbox();
  s.installPrimusModule(null);
  s.Module.printErr("CompileError: WebAssembly.compile(): invalid wasm module");
  try { await s.waitForAlgorithmReady(3000); } catch (e) {
    return { code: e.message, detail: e.primusDetail, snapshot: s.primusSnapshot() };
  }
  return { code: "no-error" };
}));

// 7. SDK bundle rejected by an old WebView (syntax error).
results.push(await scenario("sdk_bundle_syntax_error", async () => {
  const s = sandbox({
    importBundle: async () => { throw new SyntaxError("Unexpected token '?'"); },
    Module: { calledRun: true, asm: { callAlgorithm: () => "{}" }, PThread: { unusedWorkers: [] } }
  });
  s.Module_callAlgorithm = function () {};
  s.primusZktlsInit = function () {};
  try { await s.loadPageCoreSdk(); } catch (e) {
    return { code: e.message, detail: e.primusDetail, diag: diagOf(s) };
  }
  return { code: "no-error" };
}));

// 8. SDK bundle interrupted mid-download.
results.push(await scenario("sdk_bundle_network_error", async () => {
  const s = sandbox({
    importBundle: async () => { throw new TypeError("Failed to fetch dynamically imported module"); },
    Module: { calledRun: true, asm: { callAlgorithm: () => "{}" }, PThread: { unusedWorkers: [] } }
  });
  s.Module_callAlgorithm = function () {};
  s.primusZktlsInit = function () {};
  try { await s.loadPageCoreSdk(); } catch (e) {
    return { code: e.message, detail: e.primusDetail, diag: diagOf(s) };
  }
  return { code: "no-error" };
}));

console.log("=== SUMMARY ===");
for (const r of results) console.log(r.name.padEnd(28) + " -> " + r.code);
const expected = {
  low_ram_oom: "primus_engine_oom",
  slow3g_connection_drop: "primus_asset_unreachable",
  slow3g_stalled_last_chunk: "primus_wasm_download_stalled",
  mime_html_error_page: "primus_asset_mime",
  cors_fetch_blocked: "primus_asset_unreachable",
  wasm_compile_failure: "primus_wasm_compile_failed",
  sdk_bundle_syntax_error: "primus_sdk_bundle_syntax",
  sdk_bundle_network_error: "primus_sdk_bundle_network"
};
let bad = 0;
for (const r of results) {
  if (r.code !== expected[r.name]) { bad++; console.log("MISMATCH " + r.name + " expected " + expected[r.name]); }
  if (r.name.indexOf("sdk_bundle") === 0 && !(r.diag && r.diag.error && r.diag.error.stack)) {
    bad++; console.log("MISSING DIAG STACK " + r.name);
  }
}
console.log(bad ? bad + " MISMATCH(ES)" : "ALL EXTREME SCENARIOS REPORTED PRECISE CODES");
process.exit(bad ? 1 : 0);
