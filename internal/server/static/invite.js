(function () {
  "use strict";
  // Invite page (/invite?token=): register a passkey bound to the person the
  // invite was issued for. Same flow as the setup page, but the server binds
  // the credential to the invited person (no bootstrap token involved).

  const rpId = meta("rp_id");
  const token = meta("token");

  function init() {
    const btn = document.getElementById("setup-btn");
    const result = document.getElementById("result");
    if (!btn || !result) {
      // The server-rendered page carries no form (invite invalid or used);
      // there is nothing to do in the browser.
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
      beginRegistration("/api/invites/redeem/begin", { token })
        .then((b) => {
          if (!b.ok) {
            btn.disabled = b.error === "bad_invite";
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
          return fetch("/api/invites/redeem", {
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
            // On failure the button comes back (except bad_invite: the link
            // is over, and re-tapping cannot succeed).
            if (r.out.error !== "bad_invite") {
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
