/* Vetted Room — English-only locale lock and user-facing error normalizer.
 * All browsers are served English. No navigator.language / zh-CN detection.
 * Raw backend codes, technical details and legacy Chinese text are never shown to members.
 */
(function (global) {
  "use strict";

  var CONFIG = Object.freeze({
    locale: "en",
    fallback: "en",
    detectBrowserLanguage: false
  });

  var GENERIC = "We could not complete that request. Please try again.";

  /* Legacy backend messages (including Chinese) mapped to club-appropriate English. */
  var BACKEND_TEXT = {
    "\u9080\u8bf7\u7801\u65e0\u6548": "Invalid invite code.",
    "\u9080\u8bf7\u7801\u4e0d\u5b58\u5728": "Invalid invite code.",
    "\u9080\u8bf7\u7801\u9519\u8bef": "Invalid invite code.",
    "\u9080\u8bf7\u7801\u5df2\u8fc7\u671f": "This invitation code has expired.",
    "\u9080\u8bf7\u7801\u5df2\u88ab\u4f7f\u7528": "This invitation code has already been used.",
    "\u9080\u8bf7\u7801\u5df2\u4f7f\u7528": "This invitation code has already been used.",
    "\u9080\u8bf7\u7801\u5df2\u7528\u5c3d": "This invitation code has been fully redeemed.",
    "\u9080\u8bf7\u7801\u4f7f\u7528\u6b21\u6570\u5df2\u7528\u5c3d": "This invitation code has been fully redeemed.",
    "\u90ae\u7bb1\u5df2\u6ce8\u518c": "This email address is already registered.",
    "\u8be5\u90ae\u7bb1\u5df2\u6ce8\u518c": "This email address is already registered.",
    "\u767b\u5f55\u6001\u5df2\u5931\u6548": "Your secure session has timed out. Please re-authenticate to continue.",
    "\u767b\u5f55\u6001\u7f3a\u5931": "Your secure session has timed out. Please re-authenticate to continue.",
    "\u4f1a\u8bdd\u5df2\u8fc7\u671f": "Your secure session has timed out. Please re-authenticate to continue.",
    "\u8ba4\u8bc1\u5931\u8d25": "Authentication failed. Please try again.",
    "\u9274\u6743\u5931\u8d25": "Authentication failed. Please try again.",
    "\u4ee4\u724c\u65e0\u6548\u6216\u5df2\u8fc7\u671f": "This token is invalid or has expired.",
    "\u7528\u6237\u4e0d\u5b58\u5728": "Account not found.",
    "\u4f1a\u5458\u4e0d\u5b58\u5728": "Member not found.",
    "\u8bf7\u6c42\u683c\u5f0f\u4e0d\u6b63\u786e": "Invalid request format.",
    "\u53c2\u6570\u9519\u8bef": "Invalid request format.",
    "\u9a8c\u8bc1\u5931\u8d25": "Verification failed. Please try again.",
    "\u51ed\u8bc1\u65e0\u6548": "This credential is invalid.",
    "\u51ed\u8bc1\u5df2\u8fc7\u671f": "This credential has expired.",
    "\u6311\u6218\u5df2\u8fc7\u671f": "The challenge has expired. Please request a new one.",
    "\u8d44\u4ea7\u9608\u503c\u672a\u8fbe\u5230": "The net-worth threshold was not met.",
    "\u65e0\u6cd5\u8fde\u63a5\u540e\u7aef": "Unable to reach the server. Please try again.",
    "\u64cd\u4f5c\u5931\u8d25": GENERIC,
    "\u4fdd\u5b58\u5931\u8d25": "Could not save your changes. Please try again.",
    /* Framework defaults that must never surface as raw API payloads. */
    "Not Found": "The requested item could not be found.",
    "Method Not Allowed": GENERIC,
    "Bad Request": "The request could not be processed. Please try again.",
    "Unauthorized": "Your secure session has timed out. Please re-authenticate to continue.",
    "Forbidden": "You do not have access to this resource.",
    "Internal Server Error": GENERIC,
    "Service Unavailable": "The service is temporarily unavailable. Please try again shortly.",
    "Unprocessable Entity": "The request could not be processed. Please try again."
  };

  var DIAGNOSTIC = /^(SDK error|Diagnostic|Mock issuance failed|Uncaught error|Unhandled rejection|script_timeout|script_load_error)/i;

  var CJK = /[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u3000-\u303f\uff00-\uffef]/;
  var TECHNICAL = /(sessionStorage|localStorage|indexedDB|vr_session_token|vr_admin_token|undefined|null\b|\[object |TypeError|ReferenceError|SyntaxError|PromiseRejection|Bearer\s|\bat\s+[\w./-]+\.js|HTTP\s+\d{3}|\b[a-z][a-z0-9]*_[a-z0-9_]+\b)/i;

  function own(map, key) {
    return Object.prototype.hasOwnProperty.call(map, key);
  }

  /* Returns a message that is safe to display. `extraMap` is a page-local
   * error-code -> English map (e.g. dashboard's ERROR_TEXT). */
  function normalize(raw, extraMap) {
    var text = "";
    if (typeof raw === "string") {
      text = raw.trim();
    } else if (raw && typeof raw.message === "string") {
      text = raw.message.trim();
    } else if (raw && typeof raw.detail === "string") {
      text = raw.detail.trim();
    }
    if (!text) return GENERIC;

    if (extraMap && own(extraMap, text)) return extraMap[text];
    if (own(BACKEND_TEXT, text)) return BACKEND_TEXT[text];

    for (var key in BACKEND_TEXT) {
      if (own(BACKEND_TEXT, key) && text.indexOf(key) >= 0) return BACKEND_TEXT[key];
    }

    if (DIAGNOSTIC.test(text) || CJK.test(text) || TECHNICAL.test(text) || text.length > 160) return GENERIC;
    return text;
  }

  global.VR_I18N = CONFIG;
  global.vrSafeMessage = normalize;
})(window);
