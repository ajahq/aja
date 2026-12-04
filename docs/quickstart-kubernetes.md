# Kubernetes quick start

This guide takes you from an empty computer to a Kubernetes grant that a passkey approved and that then expires. You run aja and aja-operator in a local [kind](https://kind.sigs.k8s.io/) cluster. An agent requests `get` and `list` on pods in one namespace for 10 minutes. You approve the request with your passkey. The agent uses the token. At the end of the time, the operator removes the access.

By hand, the whole guide takes about 15 minutes: about 5 minutes of work and the 10 minutes that the grant needs to expire.

## What you need

- Docker, `kind`, `helm`, `kubectl`, `curl` and `openssl`.
- A browser that can make a passkey: Chrome, Edge, Safari or Firefox. A built-in passkey (Touch ID, Windows Hello), a security key or a password manager is enough.
- `mkcert` (recommended). Passkeys work only on a page that has a trusted certificate. `mkcert` makes a certificate for `localhost` and makes your browser trust it. Run `mkcert -install` once. Without `mkcert`, see [Trust the certificate yourself](#trust-the-certificate-yourself).

You work in two terminals. Use terminal 1 for the cluster. Use terminal 2 for the agent.

## 1. Start the cluster

In terminal 1:

```bash
git clone https://github.com/ajahq/aja
cd aja
deploy/quickstart/kind.sh
```

The script makes a kind cluster and installs aja-server with Helm. It puts a small TLS proxy in front of aja. It makes a `demo` namespace with one pod. It then prints a setup link and the next steps.

kind publishes the proxy on `127.0.0.1:8443` only. No other computer reaches it. To use another port, add `--port PORT`.

## 2. Make the first passkey

1. Open the setup link in your browser. The link works one time.
2. Enter a name for the device. Select **Create passkey**.
3. Approve the passkey in the browser prompt.

aja opens the Inbox. You are `alice`, the owner. The policy of the quick start is already in place: the agent label `demo` may request `get` and `list` on pods in `demo`, for 15 minutes at most, and one person must approve.

## 3. Install the operator

In terminal 1:

```bash
deploy/quickstart/kind.sh --operator
```

The script asks aja for the trust values of the cluster. aja prints the public key of each passkey that may approve for the cluster. The script installs aja-operator with these keys as the only approvers. From now on, the cluster checks your passkey signature itself. A stolen aja server cannot make access that you did not sign.

The operator is a second step because its chart needs the key of your passkey, and you made the passkey just now. This is why the log of aja-server has one error line before this step: `cluster "quickstart" is set to operator mode, but aja-operator is not installed there`. The line is correct, because the operator is not there yet. It does not come again after this step.

The script then prints the keys that the operator trusts. Each line has the name of the approver and a fingerprint (`SHA256:` and the hash of the public key). The same fingerprint is on the **Passkeys** tab of your settings page in aja. You trust aja to show the right keys at this step, like the first connection to an SSH host. The fingerprints catch mistakes and old exports. They do not catch an aja that was already compromised at setup, because aja also shows the fingerprint on that page. For a real cluster, see [Setting up operator trust](security.md#setting-up-operator-trust) for the checks that do not depend on aja.

To see the values yourself, run:

```bash
kubectl --context kind-aja-quickstart -n aja-system exec deploy/aja-server -c aja-server -- \
  /aja operator-values --config /etc/aja/config.json --cluster quickstart
```

## 4. Enroll an agent

In terminal 2:

```bash
. ~/.aja-quickstart/aja-quickstart/env.sh
curl -fsSL https://localhost:8443/download/install.sh | sh -s -- "$HOME/aja-bin"
export PATH="$HOME/aja-bin:$PATH"
aja enroll --server https://localhost:8443 --name demo-agent --label demo --wait
```

The first line makes `curl` and `aja` trust the certificate. The second and third lines install the `aja` command from your own server.

In the browser, open **Agents**, then **Waiting to join**. Select **Approve** for `demo-agent`. Approve with your passkey. The `aja enroll` command prints `approved` and ends.

## 5. Request access

In terminal 2:

```bash
export AJA_TOKEN_FILE=~/.aja-poc/agents/demo-agent/token
aja k8s --server https://localhost:8443 --cluster quickstart --namespace demo \
  --rule pods:get,list --ttl 10m --reason "read the demo pods"
```

The command prints an approval link and waits. aja requires at least 10 minutes for a Kubernetes grant.

## 6. Approve with the passkey

1. Open the approval link in the browser.
2. Read the scope: cluster `quickstart`, namespace `demo`, resource `pods`, verbs `get` and `list`, 10 minutes. The text under **Reason** comes from the agent. The scope comes from the checked grant.
3. Select **Approve**. Approve with your passkey.

![The approval page for the Kubernetes request](../assets/screenshots/quickstart-approval-light.png)

Your passkey signs the digest of the exact grant. aja-operator verifies that signature and makes a ServiceAccount, a Role and a RoleBinding. Terminal 2 prints `KUBECONFIG=...`. This file holds a sealed token that only the agent could open.

## 7. Use the token

In terminal 2:

```bash
export KUBECONFIG=<the path that aja printed>
kubectl --server "$AJA_QS_API" get pods -n demo
kubectl --server "$AJA_QS_API" delete pod hello -n demo
kubectl --server "$AJA_QS_API" auth can-i --list -n demo
```

The first command shows the pod `hello`. The second command fails with `Forbidden`: the agent has no `delete`. The third command shows `pods` with `[get list]` and the standard review rights that every account has. Try `get pods -n default` and `get secrets -n demo`. Both fail.

The kubeconfig names the address of the API server inside the cluster. On your computer, the API server is at the address in `$AJA_QS_API`, so you pass `--server`.

In the browser, open the **Active** tab of the Inbox. The request shows with the time left.

![The Active tab with the approved request](../assets/screenshots/quickstart-active-light.png)

## 8. Watch it expire

In terminal 1, look at what the operator made:

```bash
kubectl --context kind-aja-quickstart get accessgrants
kubectl --context kind-aja-quickstart get serviceaccounts -n aja-identities
kubectl --context kind-aja-quickstart get role,rolebinding -n demo
```

After 10 minutes, aja deletes the AccessGrant. The operator then removes the ServiceAccount, the Role and the RoleBinding. This takes less than a minute. Run the three commands again. The objects are gone. The agent token stops working, and the `hello` pod keeps running.

## Clean up

```bash
deploy/quickstart/kind.sh --delete
```

This deletes the kind cluster and the certificate files in `~/.aja-quickstart`.

## Trust the certificate yourself

Without `mkcert`, the script makes its own local CA and a certificate for `localhost` with `openssl`. The CA file is `~/.aja-quickstart/aja-quickstart/ca.pem`. Add it to the trust store of your system and your browser. Then start again with `kind.sh --delete` and `kind.sh`.

- macOS: `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.pem`
- Debian and Ubuntu: copy the file to `/usr/local/share/ca-certificates/aja-quickstart.crt` and run `sudo update-ca-certificates`. Chrome and Firefox on Linux use their own store: import the file in the browser settings.

Do not use this CA for anything else. Delete it when you finish. A browser that shows a certificate warning refuses passkeys.

## How the quick start works

- **TLS.** aja speaks plain HTTP. A passkey needs a secure context, and aja-operator refuses an `http://` origin. The proxy (nginx, in `deploy/quickstart/tls-proxy.yaml`) ends TLS with a certificate for `localhost`. No security check is weaker. The server and the operator use `https://localhost:8443` as their origin.
- **Client address.** The proxy sets `X-Forwarded-For` to the address that it saw. aja trusts that header only from the pod network of the kind cluster (`trusted_proxies` in `aja-server-values.yaml`). The approval page then shows the address of your browser as the cluster sees it, and not the address of the proxy pod. In the quick start, aja trusts the whole pod network as its proxy. Any pod in the cluster can then forge the client address that approvers see and that the audit log keeps. The address decides no access. A real install trusts only the address of its own proxy.
- **Charts.** Both charts come from your checkout: `charts/aja-server` and `charts/aja-operator`. The script does not fetch a chart from a registry, so the charts that you read are the charts that it installs.
- **Images.** The script pulls `ghcr.io/ajahq/aja-server` and `ghcr.io/ajahq/aja-operator` at the `appVersion` of each chart. To build both images from your checkout instead, add `--build`.
- **The policy** is in `deploy/quickstart/aja-server-values.yaml`: the People, Targets and Rules texts. Read it to see how a cluster, a namespace and a rule fit together.
- **The check.** `deploy/quickstart/verify.sh` does all the steps above in a throwaway cluster. A browser with a virtual passkey approves. It checks the token with `kubectl auth can-i` and checks that the operator removes the access at the expiry. It takes about 15 minutes. Read this before you run it: it pulls the Playwright image (about 3.6 GB), runs an `npm install` into the Docker volume `aja-quickstart-pw`, deletes any kind cluster that is named `aja-qs-verify`, and uses port 18443. Add `--build` to test the server and the operator from your checkout. CI runs `verify.sh --build` on every pull request.

## Next

- Add a Kubernetes cluster to a real aja server: the in-app page `/docs/add-kubernetes`.
- [Security design](security.md): what the passkey signs and what the operator checks.
- [The operator](operator.md): the chart, its values and the trust values.
