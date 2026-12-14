/* Vetted Room - GDPR / ePrivacy consent banner.
 *
 * Rules this implements:
 *  - Prior consent: no optional storage or third-party request happens before a choice.
 *  - Reject is as prominent and as easy as accept (no dark patterns).
 *  - Withdrawal is always available via the persistent "Cookie settings" link.
 *  - Strictly necessary storage (enrollment session, Passkey, the consent record
 *    itself) stays available regardless of the choice.
 *  - On COEP pages we never inject cross-origin fonts: the embedder policy would
 *    block them anyway, and a failed request would pollute the console.
 *
 * The only third-party request on our public pages is Google Fonts. It is
 * appearance-only, so it is gated behind "optional". Self-hosting those fonts
 * is the recommended follow-up to remove the third-party request entirely.
 */
(function () {
  "use strict";

  var STORAGE_KEY = "vr.cookie.consent.v1";
  var VERSION = 1;
  var FONT_HREF =
    "https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=Playfair+Display:wght@500;600;700&display=swap";

  var state = null;
  var banner = null;
  var listeners = [];

  function read() {
    try {
      var raw = localStorage.getItem(STORAGE_KEY);
      if (!raw) return null;
      var parsed = JSON.parse(raw);
      if (!parsed || parsed.v !== VERSION || typeof parsed.optional !== "boolean") return null;
      return parsed;
    } catch (_) {
      return null;
    }
  }

  function applyOptional(optional) {
    if (!optional) return;
    // A cross-origin-isolated (COEP: require-corp) document cannot load a
    // no-cors stylesheet from fonts.googleapis.com. Keep the system font stack.
    if (window.crossOriginIsolated) return;
    if (document.querySelector('link[data-vr-fonts="1"]')) return;
    var link = document.createElement("link");
    link.rel = "stylesheet";
    link.href = FONT_HREF;
    link.setAttribute("data-vr-fonts", "1");
    document.head.appendChild(link);
  }

  function announce() {
    var detail = { optional: !!(state && state.optional), version: VERSION };
    for (var i = 0; i < listeners.length; i++) {
      try { listeners[i](detail); } catch (_) {}
    }
    try {
      window.dispatchEvent(new CustomEvent("vr:consent-change", { detail: detail }));
    } catch (_) {}
  }

  function persist(optional) {
    state = { v: VERSION, optional: !!optional, ts: new Date().toISOString() };
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(state)); } catch (_) {}
    applyOptional(state.optional);
    hide();
    announce();
  }

  function hide() {
    if (banner) banner.style.display = "none";
  }

  function show() {
    if (banner) banner.style.display = "block";
  }

  function build() {
    var wrap = document.createElement("div");
    wrap.id = "vr-consent";
    wrap.setAttribute("role", "dialog");
    wrap.setAttribute("aria-modal", "false");
    wrap.setAttribute("aria-labelledby", "vr-consent-title");
    wrap.style.cssText = [
      "position:fixed", "left:16px", "right:16px", "bottom:16px", "z-index:9999",
      "max-width:760px", "margin:0 auto", "display:none",
      "background:rgba(18,18,20,.97)", "border:1px solid rgba(217,184,127,.35)",
      "border-radius:16px", "box-shadow:0 18px 60px rgba(0,0,0,.55)",
      "padding:22px 24px", "color:#e4e4e7", "font:14px/1.65 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif",
      "backdrop-filter:blur(12px)"
    ].join(";");

    var title = document.createElement("div");
    title.id = "vr-consent-title";
    title.textContent = "Cookie preferences";
    title.style.cssText = "margin:0 0 8px;font-size:15px;font-weight:600;color:#f3dfb4;letter-spacing:.02em";
    wrap.appendChild(title);

    var text = document.createElement("p");
    text.textContent =
      "We use strictly necessary storage to keep your invitation enrollment and Passkey working. " +
      "Optional storage is used only for appearance (web fonts) and, in future, analytics. " +
      "We do not set advertising or tracking cookies. You can accept or reject optional storage, " +
      "and change your choice at any time from “Cookie settings” in the footer.";
    text.style.cssText = "margin:0 0 16px;color:#a1a1aa";
    wrap.appendChild(text);

    var row = document.createElement("div");
    row.style.cssText = "display:flex;flex-wrap:wrap;gap:10px;align-items:center";
    wrap.appendChild(row);

    function button(label, primary, action) {
      var btn = document.createElement("button");
      btn.type = "button";
      btn.textContent = label;
      btn.setAttribute("data-vr-consent", action);
      btn.style.cssText = primary
        ? "flex:1 1 160px;padding:11px 16px;border-radius:9999px;border:0;cursor:pointer;font-weight:600;color:#17150f;background:linear-gradient(112deg,#d9b87f,#f0dcb0,#c8a45f)"
        : "flex:1 1 160px;padding:11px 16px;border-radius:9999px;cursor:pointer;font-weight:500;color:#d4d4d8;border:1px solid rgba(255,255,255,.18);background:rgba(255,255,255,.04)";
      btn.addEventListener("click", function () { persist(action === "accept"); });
      row.appendChild(btn);
    }
    // Reject is first and visually equal in size — GDPR requires no nudging.
    button("Essential only", false, "reject");
    button("Accept all", true, "accept");

    var fine = document.createElement("p");
    fine.textContent = "Essential storage is always on and cannot be switched off. See our Privacy Notice for details.";
    fine.style.cssText = "margin:12px 0 0;font-size:12px;color:#71717a";
    wrap.appendChild(fine);

    if (document.getElementById("tabbar")) {
      wrap.style.bottom = "88px";
    }
    document.body.appendChild(wrap);
    banner = wrap;

    // Persistent withdrawal entry point.
    // Hardcoded pixel values: some Android/HarmonyOS WebViews ignore env() and
    // drop the whole calc() declaration, which used to fall back to 6px and
    // overlap the dashboard tab bar. On the dashboard the link is hidden by
    // CSS ([data-vr-consent-open]) anyway; 80px is a belt-and-braces fallback.
    // build() runs on DOMContentLoaded, so #tabbar is already in the DOM.
    var hasTabbar = !!document.getElementById("tabbar");
    var linkBottom = hasTabbar ? "80px" : "6px";
    var link = document.createElement("button");
    link.type = "button";
    link.textContent = "Cookie settings";
    link.setAttribute("data-vr-consent-open", "1");
    link.style.cssText =
      "position:fixed;right:14px;bottom:" + linkBottom + ";z-index:9998;background:none;border:0;cursor:pointer;" +
      "padding:4px 6px;font:11px/1.2 -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;" +
      "color:#71717a;text-decoration:underline;text-underline-offset:2px";
    link.addEventListener("click", show);
    document.body.appendChild(link);
  }

  function init() {
    state = read();
    if (state) {
      applyOptional(state.optional);
      announce();
    } else {
      show();
    }
  }

  window.VRCookieConsent = {
    granted: function () { return !!(state && state.optional); },
    decided: function () { return !!state; },
    version: VERSION,
    open: show,
    onChange: function (fn) { if (typeof fn === "function") listeners.push(fn); }
  };

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () { build(); init(); });
  } else {
    build();
    init();
  }
})();
