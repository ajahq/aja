// Shared helpers for the page scripts, behind one global: aja.
// Loaded before every other script. No build step, no dependencies.
//
//   aja.el(id)                  document.getElementById
//   aja.h(tag, props, ...kids)  build an element; text is always text
//   aja.api(path, options)      fetch JSON from the server, with one error shape
//   aja.toastError(err)         show an error as the page's toast
//   aja.errorList(box, errs, renderOne)
//                               show errors: the count and the first, the
//                               rest behind "Show all N" (renderOne builds
//                               the line of one error)
//   aja.instTag(inst)           short tag of an agent incarnation
//   aja.instChip(inst)          the tag as a small element (null when unknown)
//   aja.sourceWhere(ip, peer)   "IP (via peer)" text, "" when there is no IP

(() => {
  const el = (id) => document.getElementById(id);

  // h builds an element. props may carry className, textContent, on* listeners
  // (onclick: fn) and plain attributes (type, href, aria-*, data-*). A prop
  // set to null, undefined or false is skipped; true sets an empty attribute.
  // String and number children become text nodes: nothing is ever parsed as
  // HTML. Node children are appended as they are; null and false are skipped.
  const h = (tag, props, ...children) => {
    const node = document.createElement(tag);
    for (const key of Object.keys(props || {})) {
      const value = props[key];
      if (value === null || value === undefined || value === false) {
        continue;
      }
      if (key === "className" || key === "textContent") {
        node[key] = value;
      } else if (key.startsWith("on") && typeof value === "function") {
        node.addEventListener(key.slice(2).toLowerCase(), value);
      } else {
        node.setAttribute(key, value === true ? "" : String(value));
      }
    }
    for (const child of children) {
      if (child === null || child === undefined || child === false) {
        continue;
      }
      if (typeof child === "string" || typeof child === "number") {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
    return node;
  };

  const apiError = (status, body) => {
    const fields = body && typeof body === "object" ? body : {};
    const message =
      typeof fields.message === "string" && fields.message
        ? fields.message
        : "The server could not do that (error " + status + "). Try again.";
    const err = new Error(message);
    err.status = status;
    err.code = typeof fields.error === "string" ? fields.error : "";
    return err;
  };

  // api fetches path and resolves to the parsed JSON body (null when the
  // body is empty). options: method, headers, and json (a value sent as the
  // JSON body). Non-GET requests carry the X-Aja header. A 401 sends the
  // person to the sign-in page and then rejects like any other failure.
  // Any other non-2xx status rejects with an Error that has status, code
  // (the body's "error") and message (the body's "message").
  const api = (path, options) => {
    const opts = options || {};
    const method = (opts.method || (opts.json === undefined ? "GET" : "POST")).toUpperCase();
    const headers = Object.assign({}, opts.headers);
    const init = { method, credentials: "same-origin", headers };
    if (method !== "GET") {
      headers["X-Aja"] = "1";
    }
    if (opts.json !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(opts.json);
    }
    return fetch(path, init).then((res) =>
      res.text().then((text) => {
        let body = null;
        if (text) {
          try {
            body = JSON.parse(text);
          } catch {
            // A body that is not JSON (a proxy's error page): the status
            // alone describes the failure.
            body = null;
          }
        }
        if (res.status === 401) {
          window.location.href =
            "/signin?next=" + encodeURIComponent(window.location.pathname + window.location.search);
        }
        if (!res.ok) {
          throw apiError(res.status, body);
        }
        return body;
      }),
    );
  };

  // toastError shows err.message as the page's toast. It is safe to pass to
  // .catch directly: .catch(aja.toastError).
  const toastError = (err) => {
    const text = err && err.message ? err.message : "Something went wrong. Try again.";
    if (typeof toast === "function") {
      toast(text);
    } else {
      console.error(text);
    }
  };

  // instTag returns the short tag of an agent incarnation: the last 4
  // characters of its id or fingerprint ("enrolled:enr_3f9k" gives "3f9k"),
  // "legacy" for the config agent of a record from before 0.3.12 and "" when
  // the incarnation is unknown. internal/server/incarnation.go has the same
  // function (instTag).
  const instTag = (inst) => {
    if (typeof inst !== "string" || inst === "") {
      return "";
    }
    if (inst === "config") {
      return "legacy";
    }
    const colon = inst.indexOf(":");
    if (colon < 0 || colon === inst.length - 1) {
      return "";
    }
    // The last 4 characters of the id after the colon, as incarnation.go.
    return inst.slice(colon + 1).slice(-4);
  };

  // instChip builds the small tag shown next to an agent name, "· 3f9k",
  // with the full incarnation in its title. It is null when the incarnation
  // is unknown. Two agents that used one name show two different tags.
  const instChip = (inst) => {
    const tag = instTag(inst);
    if (!tag) {
      return null;
    }
    return h("span", {
      className: "inst-tag mono muted small",
      title: "Incarnation: " + inst,
      textContent: " \u00b7 " + tag,
    });
  };

  // sourceWhere words where a call came from: the client IP and, when the
  // connection was opened by a different address (a proxy), "(via peer)".
  // It is "" when there is no IP. Only admins get these fields.
  const sourceWhere = (ip, peer) => {
    if (typeof ip !== "string" || ip === "") {
      return "";
    }
    if (typeof peer === "string" && peer !== "" && peer !== ip) {
      return ip + " (via " + peer + ")";
    }
    return ip;
  };

  // legacyWarnings shows, on the pages where a policy is read or changed, the
  // refused items that the policy in force still holds (GET /api/policy
  // .warnings). They run, but a proposal cannot rely on them: the list says
  // which rule to fix first.
  const legacyWarnings = () => {
    const path = window.location.pathname;
    if (!/^\/(rules|targets|people|access\/proposal)/.test(path)) {
      return;
    }
    fetch("/api/policy?text=rules")
      .then((res) => (res.ok ? res.json() : null))
      .then((data) => {
        const list = data && Array.isArray(data.warnings) ? data.warnings : [];
        const main = el("main");
        if (list.length === 0 || !main || el("legacy-warnings")) {
          return;
        }
        const box = h(
          "div",
          { id: "legacy-warnings", className: "result error", role: "alert" },
          h(
            "strong",
            {},
            "The policy in force holds items that are refused now. They still run. Fix them first: until then only a Rules or Targets change that removes them can apply.",
          ),
        );
        for (const w of list) {
          box.appendChild(
            h(
              "div",
              { className: "err-line" },
              (w.text || "") + (w.line ? ":" + w.line : "") + " " + w.code + ": " + w.message,
            ),
          );
        }
        main.insertBefore(box, main.firstChild);
      })
      .catch(() => {
        // The banner is a courtesy: a failed fetch shows nothing.
      });
  };
  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("DOMContentLoaded", legacyWarnings);
  }

  // errorList shows a list of errors in box: with more than one, the count
  // line and only the first error, the rest behind a button at the end. It never
  // builds error text itself: renderOne(err) returns the element of one
  // error. It clears box first and returns the number of errors.
  const errorList = (box, errs, renderOne) => {
    while (box.firstChild) {
      box.removeChild(box.firstChild);
    }
    const list = Array.isArray(errs) ? errs : [];
    if (list.length === 0) {
      return 0;
    }
    const firstEl = renderOne(list[0]);
    if (list.length === 1) {
      box.appendChild(firstEl);
      return 1;
    }
    const n = list.length;
    box.appendChild(h("p", { className: "err-count" }, n + " errors. The first:"));
    // h takes true as a boolean attribute, so the hidden flag is set as the
    // property: the rest stays out of view until the button is clicked.
    const rest = h("div", { className: "err-rest" });
    rest.hidden = true;
    for (let i = 1; i < n; i++) {
      rest.appendChild(renderOne(list[i]));
    }
    const btn = h("button", {
      className: "link",
      type: "button",
      "aria-expanded": "false",
      textContent: "Show all " + n,
    });
    btn.addEventListener("click", () => {
      const show = rest.hidden;
      rest.hidden = !show;
      btn.setAttribute("aria-expanded", show ? "true" : "false");
      btn.textContent = show ? "Hide the others" : "Show all " + n;
    });
    box.appendChild(firstEl);
    box.appendChild(rest);
    box.appendChild(btn);
    return n;
  };

  // globalThis is window in a browser; page scripts read the bare name aja.
  globalThis.aja = Object.freeze({
    el,
    h,
    api,
    toastError,
    instTag,
    instChip,
    sourceWhere,
    errorList,
  });
})();
