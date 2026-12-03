// The Delete pool button on the pool page (0.3.21): the real pools.js runs on
// the shared node DOM. The button shows only for a revoked pool with no agents,
// asks twice, and a deleted pool gets a plain note, not an error.

package server_test

import (
	_ "embed"
	"testing"
)

// poolsPageNode runs pools.js with the server answering GET /api/pools/ci (or
// /api/pools) with status and body, then the script.
func poolsPageNode(t *testing.T, root, status, body, script string) {
	t.Helper()
	runNode(t, srcUtilJS+"\n"+refreshDom+`
for (const id of ["`+root+`", "pool-title"]) { globalThis.__els[id] = mkEl("div"); }
globalThis.meta = (k) => (k === "pool" ? "ci" : k === "credential_ids" ? "[]" : "");
globalThis.__fetched = [];
globalThis.fetch = (url, init) => {
  globalThis.__fetched.push(String(url) + " " + ((init && init.method) || "GET"));
  const reply = `+body+`;
  return Promise.resolve({ ok: `+status+` < 300, status: `+status+`, text: () => Promise.resolve(JSON.stringify(reply)) });
};
const byId = (id) => globalThis.__all.find((e) => e.attrs && e.attrs.id === id) || null;
`+srcPoolsJS+`
await wait();
`+script)
}

const poolsViewBody = `(live, revoked) => ({
  pool: { name: "ci", id: "pool_1", labels: [], allowed_labels: [], rules: [], max_agents: 50, joins_per_hour: 30,
          expires_at: 0, lifetime_hours: 0, inactive_days: 0, key: { id: "k", source: "generated", can_export: false, public_key: "p" },
          rev: 2, revoked, revoked_at: 1700000000, revoked_by: "gracie", expired: false, created_by: "gracie",
          created_at: 1690000000, live, joins_last_hour: 0, can_manage: true },
  agents: [], recent_joins: [],
})`

func TestPoolPageDeleteButtonOnlyWhenRevokedAndEmpty(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name          string
		live          int
		revoked, want string
	}{
		{"open", 0, "false", "no"},
		{"revoked with agents", 2, "true", "no"},
		{"revoked and empty", 0, "true", "yes"},
	}
	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			poolsPageNode(t, "pool-root", "200", "("+poolsViewBody+")("+itoa(c.live)+", "+c.revoked+")", `
const b = byId("pool-delete");
if (`+"\""+c.want+"\""+` === "yes" && !b) { throw new Error("no Delete pool button for a revoked, empty pool"); }
if (`+"\""+c.want+"\""+` === "no" && b) { throw new Error("Delete pool button shown: `+c.name+`"); }
if (b) {
  if (b.textContent !== "Delete pool") { throw new Error("label: " + b.textContent); }
  const before = globalThis.__fetched.length;
  b.listeners.click[0]();
  if (b.textContent.indexOf("Yes, delete") !== 0) { throw new Error("the first click must ask again: " + b.textContent); }
  if (globalThis.__fetched.length !== before) { throw new Error("the first click called the server"); }
  b.listeners.click[0]();
  await wait();
  if (!globalThis.__fetched.some((u) => u.indexOf("/api/pools/document?action=delete&name=ci") === 0)) {
    throw new Error("the second click did not ask for the delete document: " + globalThis.__fetched.join(" | "));
  }
}
`)
		})
	}
}

func TestPoolPageOfADeletedPoolIsAPlainNote(t *testing.T) {
	t.Parallel()
	poolsPageNode(t, "pool-root", "410", `{ error: "pool_deleted", message: "This pool was deleted.", name: "ci" }`, `
const note = byId("pool-deleted");
if (!note || note.textContent.indexOf("This pool was deleted") === -1) { throw new Error("no deleted note"); }
const root = globalThis.__els["pool-root"];
if (root.textContent.indexOf("No such pool") !== -1 || root.textContent.indexOf("Something went wrong") !== -1) {
  throw new Error("shown as an error: " + root.textContent);
}
const link = byId("pool-history");
if (!link || link.attrs.href !== "/history?pool=ci#audit") { throw new Error("history link: " + (link && link.attrs.href)); }
`)
}

func TestPoolsTabNotesDeletedPools(t *testing.T) {
	t.Parallel()
	poolsPageNode(t, "pools-root", "200", `{ pools: [], can_label: true, name_max: 16, deleted: 2 }`, `
const n = byId("pools-deleted");
if (!n || n.textContent.indexOf("2 deleted pools") !== 0) { throw new Error("deleted note: " + (n && n.textContent)); }
`)
	poolsPageNode(t, "pools-root", "200", `{ pools: [], can_label: true, name_max: 16, deleted: 0 }`, `
if (byId("pools-deleted")) { throw new Error("a deleted note with none deleted"); }
`)
}
