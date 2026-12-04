# The README story: how it was captured

The screenshots at the top of the [README](../../README.md) come from a real run. Nothing in them is typed by hand: they are rendered from the transcript of one `claude -p` session, and from the real approval page.

## What ran

- A throwaway kind cluster, made with `deploy/quickstart/kind.sh --build`, with the aja cluster target named `prod`, the namespace `payments` and the workload in `payments.yaml`. It runs out of memory on purpose.
- Policy for the namespace: one rule for agents with the label `ops` (`get` and `list` on `pods`, `pods/log`, `events` and `deployments.apps`, 15 minutes at most, one approval from a person). The operator trusts the same resources and verbs as its ceiling. Nothing else.
- The target `api` is the address of the kind node (`https://<node-ip>:6443`), which both the aja pod and the agent's computer reach. The agent's kubeconfig names that address.
- An agent `ops-agent` (label `ops`), enrolled with `aja enroll --wait` and approved in the browser. Its HOME has no `~/.kube/config` and `KUBECONFIG` is unset: the only way into the cluster is through aja. `AJA_TOKEN_FILE` points at its token, and a `CLAUDE.md` in its working directory says that the machine is already enrolled.
- The agent: `claude -p "Tell me why my pods are dying in my prod cluster. Here's the skill to get access: https://localhost:8443/skills/aja/SKILL.md" --model sonnet --allowedTools Bash --output-format stream-json --verbose`. The skill is the file that the aja server serves at `/skills/aja/SKILL.md`.
- The approval: `deploy/quickstart/verify-browser.js approve-request` (Playwright with a virtual passkey) while the agent waited. The page image is cropped after the "Approvals" row.
- The last exchange ("Try the pods again.") is a second turn in the same session, after the 10 minutes ended.

## Rendering

`render.py` turns the `stream-json` transcript into a terminal-style page, in a light and a dark theme, and `shot.js` takes a 1280 px wide screenshot of each page. The renderer never changes wording. It does three things: it replaces absolute temporary paths with `~`, it cuts long tool output with a visible `…`, and it adds the italic notes that are not part of the transcript.

```bash
CAPTURE_DIR=/path/to/capture python3 render.py ask \
  'shell:claude -p "…"' 'file:transcript.jsonl|stop_after=I can'"'"'t look at your prod pods'
```

Each part is `user:TEXT`, `shell:TEXT`, `note:TEXT` or `file:TRANSCRIPT[|stop_after=TEXT][|start_after=TEXT]`. `shot.js` runs in the Playwright container image (`NODE_PATH` set to a `@playwright/test` install), with the page directory mounted at `/r` and the output at `/out`.
