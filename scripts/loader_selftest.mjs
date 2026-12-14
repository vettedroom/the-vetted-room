// Node harness: exercises the dashboard Primus loader against stubs.
// Not shipped; proves the mobile boot path before it ever reaches a phone.
import fs from "node:fs";
import vm from "node:vm";

// Slice the loader out of the real page so the harness always tests shipped code.
const html = fs.readFileSync(new URL("../app/static/dashboard.html", import.meta.url), "utf8");
const START = "Primus Page Core — mobile zkTLS engine loader";
const marker = html.indexOf(START);
const start = html.lastIndexOf("/*", marker);
const end = html.indexOf("  function pageCoreRequestFrom(challenge)");
if (start < 0 || end < 0) throw new Error("loader markers not found in dashboard.html");
const slice = html.slice(start, end);
const SRC = "/static/vendor/page-core/";

let failures = 0;
function check(name, ok, extra) {
  if (ok) console.log("PASS " + name);
  else { failures++; console.log("FAIL " + name + (extra ? " :: " + extra : "")); }
}

function makeSandbox(opts = {}) {
  const el = () => ({ className: "", innerHTML: "", textContent: "", classList: { add() {}, remove() {}, toggle() {} } });
  const sandbox = {
    console,
    setTimeout, clearTimeout, queueMicrotask, URL, TextDecoder, TextEncoder,
    Uint8Array, ArrayBuffer, Number, String, Math, Date, JSON, Promise, Error, RegExp, Array, Object,
    performance,
    location: { href: "https://vettedroom.test/dashboard", protocol: "https:", origin: "https://vettedroom.test", pathname: "/dashboard" },
    navigator: { userAgent: "harness", hardwareConcurrency: 4 },
    sessionStorage: { store: {}, getItem(k) { return this.store[k] || null; }, setItem(k, v) { this.store[k] = v; } },
    document: {
      head: { appendChild(node) { sandbox.__appended.push(node); if (node.onload) setTimeout(() => node.onload(), 0); } },
      getElementById: () => el(),
      querySelector: () => null,
      createElement: () => ({ style: {}, dataset: {}, setAttribute() {}, remove() {} })
    },
    __appended: [],
    crossOriginIsolated: opts.isolated !== false,
    isSecureContext: true,
    SharedArrayBuffer: function () {},
    Worker: opts.Worker || class {
      constructor(url) { this.url = url; sandbox.__workers.push(url); }
      addEventListener() {}
      terminate() {}
    },
    __workers: [],
    fetch: opts.fetch,
    setStatus: function () {},
    // Node exposes instantiateStreaming; opt out to exercise the watched
    // ArrayBuffer fallback exactly as an older mobile browser would.
    WebAssembly: opts.streaming === false
      ? {
          compile: WebAssembly.compile.bind(WebAssembly),
          instantiate: WebAssembly.instantiate.bind(WebAssembly)
        }
      : WebAssembly,
    Module: opts.Module
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  vm.createContext(sandbox);
  let source = slice;
  // Shorten the download watchdogs only in the stall test, so the harness
  // proves the deadlock is reported instead of waiting 30 real seconds.
  if (opts.stallMs) {
    source = source.replace(
      "var PRIMUS_WASM_STALL_MS = 30000;",
      "var PRIMUS_WASM_STALL_MS = " + opts.stallMs + ";"
    );
  }
  if (opts.totalMs) {
    source = source.replace(
      "var PRIMUS_WASM_TOTAL_MS = 120000;",
      "var PRIMUS_WASM_TOTAL_MS = " + opts.totalMs + ";"
    );
  }
  vm.runInContext(source, sandbox, { filename: "loader.js" });
  return sandbox;
}

function wasmBuf(bytes = 2 * 1024 * 1024) {
  const b = new Uint8Array(bytes);
  b.set([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]);
  return b.buffer;
}

function okHead(type, size) {
  return async (url, init) => {
    if (init && init.method === "HEAD") {
      return { ok: true, status: 200, headers: { get: (h) => (h === "content-type" ? type : String(size)) } };
    }
    return { ok: true, status: 200, headers: { get: () => type }, body: null, arrayBuffer: async () => wasmBuf() };
  };
}

// ---------------------------------------------------------------- basic checks
{
  const s = makeSandbox({ fetch: okHead("application/wasm", 100) });
  const M = s.installPrimusModule(null);
  check("locateFile maps worker to same origin", M.locateFile("client_plugin.worker.js") === SRC + "client_plugin.worker.js", M.locateFile("client_plugin.worker.js"));
  check("locateFile maps wasm", M.locateFile("client_plugin.wasm") === SRC + "client_plugin.wasm");
  check("locateFile leaves absolute path alone", M.locateFile("/x/y.js") === "/x/y.js");
  check("mainScriptUrlOrBlob is same-origin path", M.mainScriptUrlOrBlob === SRC + "client_plugin.js", M.mainScriptUrlOrBlob);
  check("no absolute host baked in", !JSON.stringify(M).includes("thevettedroom"));
}

// ---------------------------------------------------------------- wasm guard
{
  const s = makeSandbox({ fetch: okHead("application/wasm", 100) });
  let ok = true;
  try { s.assertWasmBinary(wasmBuf()); } catch (_) { ok = false; }
  check("accepts a real wasm header", ok);

  let code = "";
  try { s.assertWasmBinary(new Uint8Array([0x3c, 0x21, 0x44, 0x4f, 0x43]).buffer); }
  catch (e) { code = e.message; }
  check("rejects an HTML error page", code === "primus_asset_mime", code);

  code = "";
  try { s.assertWasmBinary(wasmBuf(4096)); } catch (e) { code = e.message; }
  check("rejects a truncated body", code === "primus_asset_truncated", code);
}

// ---------------------------------------------------------------- asset probe
{
  const s = makeSandbox({ fetch: async () => ({ ok: false, status: 404, headers: { get: () => "" } }) });
  let code = "";
  try { await s.probeAsset(SRC + "client_plugin.wasm", "wasm"); } catch (e) { code = e.message; }
  check("probe fails fast on 404", code === "primus_asset_unavailable", code);
}
{
  const s = makeSandbox({ fetch: okHead("text/html", 10) });
  let code = "";
  try { await s.probeAsset(SRC + "client_plugin.worker.js", "javascript"); } catch (e) { code = e.message; }
  check("probe rejects wrong MIME for a worker", code === "primus_asset_mime", code);
}
{
  const s = makeSandbox({ fetch: okHead("text/javascript", 136620) });
  const size = await s.probeAsset(SRC + "client_plugin.js", "javascript");
  check("probe accepts a javascript asset", size === 136620, String(size));
}

// ---------------------------------------------------------------- worker probe
{
  const s = makeSandbox({ fetch: okHead("application/wasm", 1) });
  const r = await s.probeWorker(SRC + "client_plugin.worker.js", 60);
  check("healthy worker passes smoke test", r.ok === true, r.detail);
  check("worker built from same-origin path", s.__workers[0] === SRC + "client_plugin.worker.js", s.__workers[0]);
}
{
  const s = makeSandbox({
    fetch: okHead("application/wasm", 1),
    Worker: class { constructor() { throw new Error("SecurityError: blocked"); } }
  });
  const r = await s.probeWorker(SRC + "client_plugin.worker.js", 60);
  check("blocked worker is reported, not hung", r.ok === false && /SecurityError/.test(r.detail), r.detail);
}

// ---------------------------------------------------------------- prefetch
{
  const chunks = [new Uint8Array(wasmBuf()).subarray(0, 1024), new Uint8Array(wasmBuf()).subarray(0, 1024)];
  const s = makeSandbox({
    fetch: async () => ({
      ok: true, status: 200,
      headers: { get: (h) => (h === "content-length" ? "2048" : h === "content-encoding" ? "" : "application/wasm") },
      body: {
        getReader() {
          let i = 0;
          return { read: async () => (i < chunks.length ? { done: false, value: chunks[i++] } : { done: true }) };
        }
      }
    })
  });
  const seen = [];
  const buf = await s.prefetchWasm((got, total) => seen.push([got, total]));
  check("prefetch assembles the full body", buf.byteLength === 2048, String(buf.byteLength));
  check("prefetch reports progress", seen.length === 2 && seen[1][0] === 2048, JSON.stringify(seen));
}

// ---------------------------------------------------------------- 99% deadlock
// A reader whose second read() never settles is the exact mobile failure that
// used to freeze the UI at "Preparing the local proving engine (99%)".
{
  let cancelled = false;
  const chunk = new Uint8Array(wasmBuf()).subarray(0, 1024);
  const s = makeSandbox({
    stallMs: 40, totalMs: 3000,
    fetch: async () => ({
      ok: true, status: 200,
      headers: { get: (h) => (h === "content-length" ? "2048" : h === "content-encoding" ? "" : "application/wasm") },
      body: {
        getReader() {
          let i = 0;
          return {
            read: async () => (i++ === 0 ? { done: false, value: chunk } : new Promise(() => {})),
            cancel: async () => { cancelled = true; }
          };
        }
      }
    })
  });
  let code = "";
  const t0 = Date.now();
  try { await s.prefetchWasm(() => {}); } catch (e) { code = e.message; }
  const ms = Date.now() - t0;
  check("stalled wasm stream fails instead of hanging at 99%", code === "primus_wasm_download_stalled", code + " after " + ms + "ms");
  check("stalled wasm stream is cancelled", cancelled === true);
  check("stall is reported fast", ms < 1500, ms + "ms");
  check("stall detail carries byte accounting", /no wasm bytes.*bytes/.test(s.primusEngine.lastError || ""), s.primusEngine.lastError);
}

// ---------------------------------------------------------------- gzip ratio
// Compressed content-length vs decompressed stream made the bar pin at 99%
// even on a perfectly healthy download. Progress must drop the bogus ratio.
{
  const chunks = [new Uint8Array(512), new Uint8Array(512)];
  const s = makeSandbox({
    fetch: async () => ({
      ok: true, status: 200,
      headers: {
        get: (h) => (h === "content-length" ? "600" : h === "content-encoding" ? "gzip" : "application/wasm")
      },
      body: {
        getReader() {
          let i = 0;
          return { read: async () => (i < chunks.length ? { done: false, value: chunks[i++] } : { done: true }) };
        }
      }
    })
  });
  const seen = [];
  await s.prefetchWasm((got, total) => seen.push([got, total]));
  check("compressed wasm does not report a false percentage", seen.every((x) => x[1] === 0), JSON.stringify(seen));
  check("compressed wasm records its encoding", s.primusEngine.wasmEncoding === "gzip", s.primusEngine.wasmEncoding);
}

// ---------------------------------------------------------------- full boot
{
  const s = makeSandbox({
    fetch: async (url, init) => {
      if (init && init.method === "HEAD") {
        const type = /\.wasm$/.test(url) ? "application/wasm" : "text/javascript";
        return { ok: true, status: 200, headers: { get: (h) => (h === "content-type" ? type : "1000") } };
      }
      return { ok: true, status: 200, headers: { get: () => "application/wasm" }, body: null, arrayBuffer: async () => wasmBuf() };
    },
    streaming: false,
    Module: { calledRun: true, asm: { callAlgorithm: () => "{}" }, PThread: { unusedWorkers: [] } }
  });
  s.Module_callAlgorithm = function () {};
  s.primusZktlsInit = function () {};
  await s.loadPageCoreRuntime();
  const M = s.Module;
  check("boot sets wasmBinary for ArrayBuffer instantiation", !!M.wasmBinary && M.wasmBinary.byteLength > 0);
  check("boot pins glue to same origin", M.mainScriptUrlOrBlob === SRC + "client_plugin.js");
  const injected = s.__appended.map((x) => x.src);
  check("boot injects primus_zk.js before the glue", injected[0] === SRC + "primus_zk.js" && injected[1] === SRC + "client_plugin.js", JSON.stringify(injected));

  const ready = await s.waitForAlgorithmReady(2000);
  check("ready gate returns Module once calledRun flips", ready === M);
}

// ---------------------------------------------------------------- streaming boot
// Setting Module.wasmBinary would disable Emscripten's instantiateStreaming
// and force a second full-size JS buffer — the low-end mobile OOM path.
{
  let gets = 0;
  const s = makeSandbox({
    fetch: async (url, init) => {
      if (init && init.method === "HEAD") {
        const type = /\.wasm$/.test(url) ? "application/wasm" : "text/javascript";
        return { ok: true, status: 200, headers: { get: (h) => (h === "content-type" ? type : "1000") } };
      }
      gets++;
      return { ok: true, status: 200, headers: { get: () => "application/wasm" }, body: null, arrayBuffer: async () => wasmBuf() };
    },
    Module: { wasmBinary: new Uint8Array(8).buffer, calledRun: true, asm: { callAlgorithm: () => "{}" }, PThread: { unusedWorkers: [] } }
  });
  s.Module_callAlgorithm = function () {};
  s.primusZktlsInit = function () {};
  await s.loadPageCoreRuntime();
  check("streaming boot leaves Module.wasmBinary unset", !Object.prototype.hasOwnProperty.call(s.Module, "wasmBinary"));
  check("streaming boot records its mode", s.primusEngine.compileMode === "streaming", s.primusEngine.compileMode);
  check("streaming boot does not prefetch the whole wasm", gets === 0, gets + " GET(s)");
  check("stale wasmBinary is cleared before boot", !s.Module.wasmBinary);
}

// ---------------------------------------------------------------- no isolation
{
  const s = makeSandbox({ isolated: false, fetch: okHead("application/wasm", 1) });
  let code = "";
  try { await s.loadPageCoreRuntime(); } catch (e) { code = e.message; }
  check("missing cross-origin isolation is reported", code === "primus_sdk_isolation_required", code);
}

// ---------------------------------------------------------------- timeout path
{
  const s = makeSandbox({
    fetch: async (url, init) => {
      if (init && init.method === "HEAD") {
        const type = /\.wasm$/.test(url) ? "application/wasm" : "text/javascript";
        return { ok: true, status: 200, headers: { get: (h) => (h === "content-type" ? type : "1000") } };
      }
      return { ok: true, status: 200, headers: { get: () => "application/wasm" }, body: null, arrayBuffer: async () => wasmBuf() };
    },
    Module: { calledRun: false }
  });
  let code = "", detail = "";
  try { await s.waitForAlgorithmReady(400); } catch (e) { code = e.message; detail = e.primusDetail || ""; }
  check("stalled engine times out with a snapshot", code === "primus_engine_timeout" && detail.includes("calledRun=false"), code + " | " + detail);
}

// ---------------------------------------------------------------- abort path
// Out-of-memory / wasm instantiation failure used to wait the full 180 s.
{
  const s = makeSandbox({
    fetch: async (url, init) => {
      if (init && init.method === "HEAD") {
        const type = /\.wasm$/.test(url) ? "application/wasm" : "text/javascript";
        return { ok: true, status: 200, headers: { get: (h) => (h === "content-type" ? type : "1000") } };
      }
      return { ok: true, status: 200, headers: { get: () => "application/wasm" }, body: null, arrayBuffer: async () => wasmBuf() };
    },
    Module: { calledRun: false }
  });
  s.installPrimusModule(null).onAbort("memory access out of bounds");
  let code = "", detail = "";
  const t0 = Date.now();
  try { await s.waitForAlgorithmReady(3000); } catch (e) { code = e.message; detail = e.primusDetail || ""; }
  check("engine abort fails fast", code === "primus_engine_aborted" && Date.now() - t0 < 1000, code);
  check("abort snapshot carries the reason", detail.includes("abort=memory access out of bounds"), detail);
}

console.log(failures === 0 ? "\nALL LOADER CHECKS PASSED" : `\n${failures} CHECK(S) FAILED`);
process.exit(failures === 0 ? 0 : 1);
