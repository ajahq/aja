(function () {
  "use strict";
  // Sign-in page (/signin): passkey sign-in.
  // The challenge is computed locally from the nonce:
  // SHA-256( UTF-8("aja-poc signin") || 0x00 || nonce_bytes ).

  const rpId = meta("rp_id");
  const allowIds = JSON.parse(meta("credential_ids") || "[]");

  function nextUrl() {
    const params = new URLSearchParams(window.location.search);
    const next = params.get("next");
    if (next && next.indexOf("/") === 0 && next.indexOf("//") !== 0 && next.indexOf("\\") === -1) {
      // A cold load of /teams#agents while signed out is redirected by the
      // server, which cannot see the #fragment. The browser carries the
      // fragment onto the sign-in URL: keep it on the way back.
      const hash = window.location.hash;
      if (hash && hash.length > 1 && hash.indexOf("\\") === -1 && next.indexOf("#") === -1) {
        return next + hash;
      }
      return next;
    }
    return "/";
  }

  // ssoHref is the address of the SSO sign-in button: the same next as the
  // passkey path (fragment kept), URL-escaped. The server checks it again.
  function ssoHref() {
    return "/signin/oidc?next=" + encodeURIComponent(nextUrl());
  }

  function showResult(text) {
    const result = document.getElementById("result");
    window.ajaShow(result, text);
  }

  function init() {
    // The SSO button is drawn by the server, which cannot see the #fragment
    // of the address: the page adds it.
    const sso = document.getElementById("oidc-signin");
    if (sso) {
      sso.setAttribute("href", ssoHref());
    }
    const btn = document.getElementById("signin-btn");
    btn.addEventListener("click", () => {
      showResult("");
      // The sign-in button stays disabled for the whole ceremony and its
      // POST, re-enabled only on failure: double taps would consume the
      // nonce and fail with a raw bad_nonce.
      btn.disabled = true;
      fetch("/api/signin/begin", { method: "POST" })
        .then((res) => {
          return res.json();
        })
        .then((out) => {
          if (!out.nonce) {
            btn.disabled = false;
            showResult("Could not start sign-in.");
            return;
          }
          const nonceBytes = unb64url(out.nonce);
          // preimage = UTF-8("aja-poc signin") || 0x00 || nonce_bytes
          const pre = new Uint8Array(14 + 1 + nonceBytes.length);
          pre.set(new TextEncoder().encode("aja-poc signin"), 0);
          pre[14] = 0x00;
          pre.set(nonceBytes, 15);
          return crypto.subtle.digest("SHA-256", pre).then((d) => {
            const challenge = new Uint8Array(d);
            const allow = [];
            for (let k = 0; k < allowIds.length; k++) {
              allow.push({ type: "public-key", id: unb64url(allowIds[k]) });
            }
            return navigator.credentials
              .get({
                publicKey: {
                  challenge,
                  rpId,
                  userVerification: "required",
                  allowCredentials: allow,
                },
              })
              .then((cred) => {
                if (!cred) {
                  btn.disabled = false;
                  // A NotAllowedError (prompt cancelled / no passkey found) gets
                  // its own friendly text; anything else means no passkey was
                  // used.
                  showResult(friendlyErrorText(cred));
                  return;
                }
                const response = cred.response;
                const body = {
                  nonce: out.nonce,
                  credential_id: b64url(new Uint8Array(cred.rawId)),
                  client_data_json: b64url(new Uint8Array(response.clientDataJSON)),
                  authenticator_data: b64url(new Uint8Array(response.authenticatorData)),
                  signature: b64url(new Uint8Array(response.signature)),
                };
                return fetch("/api/signin/finish", {
                  method: "POST",
                  headers: { "Content-Type": "application/json" },
                  body: JSON.stringify(body),
                }).then((res) => {
                  return res.json().then((fin) => {
                    return { ok: res.ok, fin };
                  });
                });
              });
          });
        })
        .then((r) => {
          if (!r) {
            btn.disabled = false;
            return;
          }
          if (r.ok) {
            window.location.href = "/signin/redirect?next=" + encodeURIComponent(nextUrl());
          } else {
            // A double tap can consume the nonce (bad_nonce): keep the button
            // disabled so the user is not stuck without a way to retry.
            if (r.fin.error !== "bad_nonce") {
              btn.disabled = false;
            }
            showResult(friendlyErrorText(r.fin.error || "sign-in failed"));
          }
        })
        .catch((e) => {
          btn.disabled = false;
          showResult(friendlyErrorText(String(e)));
        });
    });
  }

  document.addEventListener("DOMContentLoaded", init);
})();
