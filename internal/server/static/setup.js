(function () {
  "use strict";
  // Setup page (/setup?token=): bootstrap passkey registration.

  const rpId = meta("rp_id");
  const token = meta("token");

  function init() {
    const btn = document.getElementById("setup-btn");
    const result = document.getElementById("result");
    if (!btn || !result) {
      // The server-rendered page carries no form (bad token or already
      // set up); there is nothing to do in the browser.
      return;
    }
    btn.addEventListener("click", () => {
      const nameInput = document.getElementById("name");
      const name = nameInput ? nameInput.value.trim() : "";
      // A blank name is allowed: the server defaults it to "Passkey <date>".
      // The Create passkey button stays disabled for the whole ceremony and
      // its POST, re-enabled only on failure: double taps would create
      // orphan passkeys.
      btn.disabled = true;
      window.ajaShow(result, "Waiting for passkey…");
      beginRegistration("/api/register/begin", { token })
        .then((b) => {
          if (!b.ok) {
            btn.disabled = b.error === "bootstrap_closed";
            window.ajaShow(result, friendlyErrorText(b.error || "registration failed"));
            return undefined;
          }
          return createPasskey(rpId, name, b.challenge);
        })
        .then((cred) => {
          if (cred === undefined) {
            return undefined;
          }
          if (!cred) {
            btn.disabled = false;
            // A NotAllowedError (prompt cancelled / no passkey found) gets
            // its own friendly text; anything else means no credential was
            // created.
            window.ajaShow(result, friendlyErrorText(cred));
            return;
          }
          const body = Object.assign({ token, name }, registrationFields(cred));
          return fetch("/api/register", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(body),
          }).then((res) => {
            return res.json().then((out) => {
              return { ok: res.ok, out };
            });
          });
        })
        .then((r) => {
          if (!r) {
            btn.disabled = false;
            return;
          }
          if (r.ok) {
            // Signed in by the server: open the inbox.
            window.ajaShow(result, "Your passkey is ready. Opening your inbox\u2026");
            window.setTimeout(() => {
              location.href = r.out.next || "/";
            }, 800);
          } else {
            // On failure the button comes back (except bootstrap_closed: the
            // setup link is over, and re-tapping cannot succeed).
            if (r.out.error !== "bootstrap_closed") {
              btn.disabled = false;
            }
            window.ajaShow(result, friendlyErrorText(r.out.error || "registration failed"));
          }
        })
        .catch((e) => {
          btn.disabled = false;
          window.ajaShow(result, friendlyErrorText(String(e)));
        });
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
