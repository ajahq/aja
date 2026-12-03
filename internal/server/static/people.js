(function () {
  "use strict";
  // People page (/): the people list (GET /api/people) and the invite flow
  // (POST /api/invites) with a copy button for the one-time link.

  // peopleTable builds the table of the people: name, role chip, sign-in
  // method, teams and passkeys (the count and the last use).
  function peopleTable(people) {
    const wrap = document.createElement("div");
    wrap.className = "data-table-wrap people-wrap";
    const table = document.createElement("table");
    table.className = "data-table people-table";
    const thead = document.createElement("thead");
    const hr = document.createElement("tr");
    const heads = ["Person", "Role", "Sign-in", "Teams", "Passkeys"];
    for (let h = 0; h < heads.length; h++) {
      const th = document.createElement("th");
      th.textContent = heads[h];
      hr.appendChild(th);
    }
    thead.appendChild(hr);
    table.appendChild(thead);
    const tbody = document.createElement("tbody");
    table.appendChild(tbody);
    for (let i = 0; i < people.length; i++) {
      tbody.appendChild(personRow(people[i]));
    }
    wrap.appendChild(table);
    return wrap;
  }

  function personRow(person) {
    const tr = document.createElement("tr");
    tr.className = "person-row";
    const cell = function (label, className) {
      const td = document.createElement("td");
      td.setAttribute("data-label", label);
      if (className) {
        td.className = className;
      }
      tr.appendChild(td);
      return td;
    };
    cell("Person", "mono person-name").textContent = person.person;

    const role = person.role || "member";
    const roleTd = cell("Role", "");
    roleTd.setAttribute(
      "data-status",
      role === "owner" ? "accent" : role === "admin" ? "ok" : "muted",
    );
    const chip = document.createElement("span");
    chip.className = "status";
    chip.textContent = role;
    roleTd.appendChild(chip);

    const passkeys = person.passkeys || 0;
    cell("Sign-in", "").textContent = passkeys > 0 ? "passkey" : "no passkey yet";

    const teams = person.teams || [];
    const teamsTd = cell("Teams", "");
    if (teams.length > 0) {
      teamsTd.textContent = teams.join(", ");
    } else {
      teamsTd.textContent = "no team \u2014 cannot approve anything";
      teamsTd.className = "muted";
    }

    const pkTd = cell("Passkeys", "");
    pkTd.textContent =
      passkeys +
      " " +
      plural(passkeys, "passkey", "passkeys") +
      (person.last_used_at
        ? " \u00b7 last used " + fmtWhen(person.last_used_at)
        : " \u00b7 never used");
    if (person.last_used_at) {
      pkTd.title = fmtWhenTitle(person.last_used_at);
    }
    return tr;
  }

  // loadPeople loads the people panel of the People page (/people).
  // Named loadPeople (not load) so it does not collide with access.js's
  // global load() on the same page: both are classic scripts sharing the
  // global scope, and access.js's DOMContentLoaded handler calls load().
  function loadPeople() {
    fetch("/api/people")
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=" + signinNext();
          return null;
        }
        return res.json();
      })
      .then((data) => {
        if (!data) {
          return;
        }
        const list = aja.el("people-list");
        while (list.firstChild) {
          list.removeChild(list.firstChild);
        }
        const people = data.people || data || [];
        if (people.length === 0) {
          const p = document.createElement("p");
          p.className = "empty";
          p.textContent = "No one is set up yet. Invite someone below to get them a one-time link.";
          list.appendChild(p);
          return;
        }
        list.appendChild(peopleTable(people));
      })
      .catch((e) => {
        window.ajaShow(aja.el("people-error"), "Could not load the people list: " + e);
      });
  }

  // clearInviteResult removes the previous invite link from the screen (the
  // link is one-time and, after a 400 or 409, may have been replaced or is
  // no longer the right one to send).
  function clearInviteResult() {
    aja.el("invite-result").hidden = true;
    aja.el("invite-link").value = "";
    aja.el("invite-expiry").textContent = "";
  }

  // canInvite reads the server's answer to "may this person send or cancel
  // invites?". The server uses the same check as the invite endpoints (an
  // admin, and the bootstrap person while the policy has no roles block)
  // and says so in the X-Aja-Can-Invite header of GET /api/invites.
  // Anything else means no.
  function canInvite(res) {
    if (!res || !res.headers || !res.headers.get) {
      return false;
    }
    return res.headers.get("X-Aja-Can-Invite") === "1";
  }

  // showInvite shows the invite section (the pending invites and the invite
  // form) to the people who may send invites, and the sentence that says
  // why it is not there to everybody else. Only one of the two is ever
  // visible (no flashing).
  function showInvite(allowed) {
    const section = aja.el("invite-section");
    const note = aja.el("invite-note");
    if (section) {
      section.hidden = !allowed;
    }
    if (note) {
      note.hidden = !!allowed;
    }
  }

  // inviteAllowed is what the page knows about "may this person send
  // invites?": null until the server answers (the X-Aja-Can-Invite header
  // of GET /api/invites), and the server's answer afterwards.
  let inviteAllowed = null;

  // inviteShown reports whether the invite section belongs on the screen:
  // the server's last answer, or (before the first answer) what the server
  // rendered: the section is rendered for an admin only.
  function inviteShown() {
    if (inviteAllowed !== null) {
      return inviteAllowed;
    }
    const section = aja.el("invite-section");
    return !!(section && !section.hidden);
  }

  // loadInvites lists the pending invites (GET /api/invites) with a Cancel
  // button (DELETE /api/invites/{name}). The answer also says whether the
  // person may send invites at all: the invite section is shown to those
  // people, and everybody else reads the sentence.
  function loadInvites() {
    if (!aja.el("invites-list")) {
      return;
    }
    fetch("/api/invites")
      .then((res) => {
        if (res.status === 401) {
          window.location.href = "/signin?next=" + signinNext();
          return null;
        }
        if (!res.ok) {
          throw new Error("http " + res.status);
        }
        inviteAllowed = canInvite(res);
        limitInviteChoices(res);
        showInvite(inviteAllowed);
        return res.json();
      })
      .then((invites) => {
        if (!invites) {
          return;
        }
        if (!inviteAllowed) {
          // The invite section is not shown to this person: the pending
          // invites are not filled in.
          return;
        }
        const list = aja.el("invites-list");
        while (list.firstChild) {
          list.removeChild(list.firstChild);
        }
        if (!invites || invites.length === 0) {
          const p = document.createElement("p");
          p.className = "empty";
          p.textContent = "No pending invites.";
          const emptyLi = document.createElement("li");
          emptyLi.appendChild(p);
          list.appendChild(emptyLi);
          return;
        }
        for (let i = 0; i < invites.length; i++) {
          (function (inv) {
            const li = document.createElement("li");
            const card = document.createElement("div");
            card.className = "people-card";
            const who = document.createElement("span");
            who.className = "who";
            who.textContent = inv.name;
            card.appendChild(who);
            const meta = document.createElement("span");
            meta.className = "muted";
            meta.textContent =
              "created " + fmtWhen(inv.created_at) + " · expires " + fmtWhen(inv.expires_at);
            meta.title = fmtWhenTitle(inv.expires_at);
            card.appendChild(meta);
            const cancel = document.createElement("button");
            cancel.type = "button";
            cancel.className = "danger";
            cancel.textContent = "Cancel";
            cancel.addEventListener("click", () => {
              cancelInvite(inv.name, cancel);
            });
            card.appendChild(cancel);
            li.appendChild(card);
            list.appendChild(li);
          })(invites[i]);
        }
      })
      .catch((e) => {
        // The server did not answer. Fail closed: the invite form stays
        // with the people it was rendered for (an admin) and is not shown
        // to anybody else; everybody else reads the sentence that says
        // why the form is not there. The error line lives outside the
        // invite section, so the message is visible either way: a
        // failure to load the pending invites is never silent.
        showInvite(inviteShown());
        window.ajaShow(aja.el("invites-error"), "Could not load the pending invites: " + e);
      });
  }

  // cancelInvite cancels one pending invite (DELETE /api/invites/{name});
  // the link stops working.
  function cancelInvite(name, btn) {
    if (btn) {
      btn.disabled = true;
    }
    fetch("/api/invites/" + encodeURIComponent(name), {
      method: "DELETE",
      headers: { "X-Aja": "1" },
    })
      .then((res) => {
        const out = res.json();
        return out.then((body) => {
          return { status: res.status, body };
        });
      })
      .then((result) => {
        if (result.status === 200) {
          toast("Invite for " + name + " cancelled.");
          loadInvites();
        } else {
          if (btn) {
            btn.disabled = false;
          }
          // A refusal that is not an admin says why, in
          // words (the server sends the message with the error code).
          const text =
            result.body.error === "not_an_admin"
              ? result.body.message || "Only admins can send or cancel invites."
              : "Could not cancel the invite: " + friendlyErrorText(result.body.error || "unknown");
          window.ajaShow(aja.el("invites-error"), text);
        }
      })
      .catch((e) => {
        if (btn) {
          btn.disabled = false;
        }
        window.ajaShow(
          aja.el("invites-error"),
          "Could not cancel the invite: " + friendlyErrorText(String(e)),
        );
      });
  }

  // inviteBodyFor is the body of POST /api/invites: the name and, when the
  // page has the "Link works for" choice, the lifetime in hours.
  function inviteBodyFor(name) {
    const body = { person: name };
    const ttl = aja.el("invite-ttl");
    if (ttl && ttl.value) {
      body.ttl_hours = parseInt(ttl.value, 10);
    }
    return body;
  }

  // limitInviteChoices hides the lifetimes the server will not accept
  // (the X-Aja-Invite-Max-Hours header of GET /api/invites).
  function limitInviteChoices(res) {
    const ttl = aja.el("invite-ttl");
    const max = parseInt(res.headers.get("X-Aja-Invite-Max-Hours") || "", 10);
    if (!ttl || !ttl.options || !max) {
      return;
    }
    for (let i = 0; i < ttl.options.length; i++) {
      const tooLong = parseInt(ttl.options[i].value, 10) > max;
      ttl.options[i].disabled = tooLong;
      if (tooLong && ttl.options[i].selected) {
        ttl.value = "1";
      }
    }
  }

  function invite() {
    const name = aja.el("invite-name").value.trim();
    if (name === "") {
      clearInviteResult();
      aja.el("invite-msg").textContent = "Enter a name first.";
      aja.el("invite-msg").hidden = false;
      aja.el("invite-msg").classList.add("error");
      return;
    }
    aja.el("invite-msg").hidden = true;
    // The Invite button stays disabled while the POST is in flight so double
    // taps cannot create duplicate one-time links, and is re-enabled after
    // every response (success or failure) so a second person can be
    // invited without reloading the page.
    const btn = aja.el("invite-btn");
    if (btn) {
      btn.disabled = true;
    }
    fetch("/api/invites", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Aja": "1" },
      body: JSON.stringify(inviteBodyFor(name)),
    })
      .then((res) => {
        const out = res.json();
        return out.then((body) => {
          return { status: res.status, body };
        });
      })
      .then((result) => {
        if (btn) {
          btn.disabled = false;
        }
        if (result.status === 200) {
          // #invite-result holds the link, Copy and the expiry; the message
          // (#invite-msg) sits outside it so a refusal is visible on its own.
          aja.el("invite-result").hidden = false;
          aja.el("invite-msg").classList.remove("error");
          aja.el("invite-link").value = result.body.url;
          aja.el("invite-expiry").textContent =
            "Valid until " + fmtWhen(result.body.expires_at) + " — the link can be used once.";
          aja.el("invite-expiry").title = fmtWhenTitle(result.body.expires_at);
          aja.el("invite-msg").textContent = "Invite created. Send the link to " + name + ".";
          aja.el("invite-msg").hidden = false;
          aja.el("invite-name").value = "";
          loadInvites();
        } else {
          // A failed invite (400 bad_name, 409 person_has_passkeys, ...):
          // the previous link is no longer the right one to send, so clear
          // it from the screen.
          clearInviteResult();
          let message =
            "Could not create the invite: " + friendlyErrorText(result.body.error || "unknown");
          if (result.body.error === "bad_name") {
            message =
              result.body.message ||
              "Use 1-32 lowercase letters, digits or '-', starting with a letter (for example: sam or sam-ops).";
          } else if (result.body.error === "person_has_passkeys") {
            message =
              result.body.message ||
              "Someone called " + name + " already has access. Pick a different name.";
          } else if (result.body.error === "not_an_admin") {
            // The refusal says in words why it is refused
            // (the server sends the message with the error code).
            message = result.body.message || "Only admins can send or cancel invites.";
          }
          // reauth_required: a stale session. Show the message with the
          // sign-in link, as the other pages do.
          if (result.body.error === "reauth_required") {
            while (aja.el("invite-msg").firstChild) {
              aja.el("invite-msg").removeChild(aja.el("invite-msg").firstChild);
            }
            aja.el("invite-msg").appendChild(reauthLink());
          } else {
            aja.el("invite-msg").textContent = message;
          }
          aja.el("invite-msg").hidden = false;
          aja.el("invite-msg").classList.add("error");
        }
      })
      .catch((e) => {
        if (btn) {
          btn.disabled = false;
        }
        aja.el("invite-msg").textContent =
          "Could not create the invite: " + friendlyErrorText(String(e));
        aja.el("invite-msg").hidden = false;
        aja.el("invite-msg").classList.add("error");
      });
  }

  function copyLink() {
    const input = aja.el("invite-link");
    const done = function (ok) {
      const msg = aja.el("invite-msg");
      msg.textContent = ok ? "Copied." : "Copy failed — select the text and copy it manually.";
      msg.hidden = false;
      msg.classList.remove("error");
      if (!ok) {
        msg.classList.add("error");
      }
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(input.value).then(
        () => {
          done(true);
        },
        () => {
          done(false);
        },
      );
    } else {
      input.select();
      try {
        done(document.execCommand("copy"));
      } catch {
        done(false);
      }
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    // Render only when this page's elements exist (people.js is loaded on
    // /people, where the panel lives; guard so it cannot throw elsewhere).
    if (!aja.el("people-list")) {
      return;
    }
    loadPeople();
    loadInvites();
    const btn = aja.el("invite-btn");
    if (btn) {
      btn.addEventListener("click", invite);
    }
    const copy = aja.el("copy-link");
    if (copy) {
      copy.addEventListener("click", copyLink);
    }
  });
})();
