// load wasm module
// 修复版：只做官方要求的全局配置注入，不手动调用 wasm 导出。
// 1) 硬编码 wasm / worker 绝对路径；
// 2) 显式设置 Module.mainScriptUrlOrBlob，避免动态注入脚本时
//    document.currentScript 为 null 导致 worker 的 importScripts 拿不到主脚本 URL；
// 3) 仍然只等待官方 onRuntimeInitialized 完成。
// 注意：绝不写死域名。这个脚本既可能在主线程执行，也可能被 pthread worker
// importScripts 进来；一旦给了跨源绝对地址，worker 内的 importScripts 会抛
// NetworkError 且不会冒泡到页面，最终表现为 calledRun 永远为 false 的“假死”。
// 因此这里只取宿主注入的同源基址，缺省用同源相对路径。
var PRIMUS_WASM_BASE = (typeof window !== "undefined" && window.Module && window.Module.__primusAssetBase)
  ? window.Module.__primusAssetBase
  : "/static/vendor/page-core/";
var Module = (typeof Module !== "undefined" && Module) ? Module : {};
if (typeof window !== "undefined") window.Module = Module;

Module.__primusAssetBase = PRIMUS_WASM_BASE;
// Emscripten resolves the pthread worker URL through locateFile("client_plugin.worker.js").
// The host page may have already installed a blob: URL for that worker (the mobile
// COEP/CORP compatibility path). Never clobber it here: a blob worker inherits the
// document's embedder policy and is the only way some iOS/HarmonyOS browsers will
// start the thread pool at all. Restoring the plain URL here reintroduces the
// silent "calledRun never flips" hang on exactly those devices.
Module.locateFile = function (path, prefix) {
  if (typeof path !== "string") return path;
  if (path === "client_plugin.worker.js" && Module.__primusWorkerCompatUrl) {
    return Module.__primusWorkerCompatUrl;
  }
  if (/^(https?:)?\/\//i.test(path) || path.charAt(0) === "/") return path;
  return PRIMUS_WASM_BASE + path;
};
// 关键：Emscripten pthread worker 会用这个值执行 importScripts。
Module.mainScriptUrlOrBlob = PRIMUS_WASM_BASE + "client_plugin.js";

var Module_callAlgorithm = null;
var Module_initError = null;

Module.onRuntimeInitialized = function () {
  try {
    Module_callAlgorithm = Module.cwrap("callAlgorithm", "string", ["string"]);
    if (typeof Module_callAlgorithm !== "function") {
      throw new Error("cwrap(callAlgorithm) did not return a function");
    }
  } catch (e) {
    Module_initError = e;
  }
};

async function waitForPrimusAlgorithm(timeoutMs) {
  var limit = timeoutMs || 120000;
  var start = (typeof performance !== "undefined" && performance.now)
    ? performance.now() : Date.now();
  while (typeof Module_callAlgorithm !== "function") {
    if (Module_initError) {
      throw new Error("wasm_runtime_init_failed: " +
        (Module_initError.message || Module_initError));
    }
    var now = (typeof performance !== "undefined" && performance.now)
      ? performance.now() : Date.now();
    if (now - start > limit) {
      throw new Error(
        "wasm_runtime_timeout: callAlgorithm not mounted after " + Math.round(now - start) +
        "ms; base=" + Module.__primusAssetBase +
        "; mainScriptUrlOrBlob=" + Module.mainScriptUrlOrBlob +
        "; calledRun=" + Module.calledRun +
        "; cwrap=" + (typeof Module.cwrap === "function") +
        "; asmExport=" + !!(Module.asm && typeof Module.asm.callAlgorithm === "function")
      );
    }
    await new Promise(function (resolve) { setTimeout(resolve, 100); });
  }
  return Module_callAlgorithm;
}

const callPrimusAlgorithm = async (params) => {
  var fn = await waitForPrimusAlgorithm();
  return fn(params);
};

primusZktlsInit = async () => {
  const params = `{"method":"init","version":"1.1.1","params":{}}`;
  const result = await callPrimusAlgorithm(params);
  return JSON.parse(result);
};

primusZktlsGetAttestation = async (paramsObj) => {
  const _paramsObj = { method: "getAttestation", version: "1.1.1", params: paramsObj };
  const params = JSON.stringify(_paramsObj);
  const result = await callPrimusAlgorithm(params);
  return JSON.parse(result);
};

primusZktlsGetAttestationResult = async (timeout = 2 * 60 * 1000) => {
  const params = `{"method":"getAttestationResult","version":"1.1.1","params":{"requestid":"1"}}`;
  return new Promise((resolve, reject) => {
    const start = performance.now();
    const tick = async () => {
      const timeGap = performance.now() - start;
      let resObj = null;
      try {
        const res = await callPrimusAlgorithm(params);
        resObj = JSON.parse(res);
      } catch (err) {
      }
      if (resObj && (resObj.retcode == "0" || resObj.retcode == "2")) {
        resolve(resObj);
      } else if (timeGap > timeout) {
        reject({ code: "timeout", data: resObj });
      } else {
        setTimeout(tick, 1000);
      }
    };
    tick();
  });
};

primusZktlsStartOffline = async (paramsObj) => {
  const _paramsObj = { method: "startOffline", version: "1.1.1", params: paramsObj };
  const params = JSON.stringify(_paramsObj);
  const result = await callPrimusAlgorithm(params);
  return JSON.parse(result);
};
