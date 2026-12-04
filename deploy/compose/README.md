# aja with Docker Compose

This option starts one aja server in one container. aja runs as one instance by design. Use it to try aja on one computer. For a shared server, use the [Helm chart](../helm/aja-server).

## Start

1. Install Docker with the Compose plugin.
2. Run these commands in this directory:

```bash
export AJA_UID=$(id -u) AJA_GID=$(id -g)
docker compose up
```

3. Find the setup link in the output. It looks like `http://localhost:8740/setup?token=...`. Open it in a browser on the same computer.
4. Make the first passkey. Then follow the steps in the guide at `/docs/get-started` (served by aja). It goes on to the first approved SSH request.

Compose publishes the port on `127.0.0.1` only. Inside the Compose network, the container listens on port 8740. Passkeys need a secure context. A browser treats `http://localhost` as a secure context.

`make compose-up` from the repository root does the same and sets `AJA_UID` and `AJA_GID` for you.

## What the init step does

The `init` service runs once before the server. It makes only what is missing:

- `config.json`: a copy of `config.example.json`, with your port in `public_url`.
- `people.aja`, `targets.aja` and `rules.aja` on the state volume: copies of the `*.example.aja` files.

The server makes its own SSH CA key on the first start. The key is `keys/ssh_ca` on the state volume. Each host trusts the public key. Download it from `/ca.pub` on the server. Do not delete the volume while hosts trust the key.

## Upgrade from 0.3.24

The init step no longer makes `secrets/ca_key`. The `./secrets` mount stays, but it holds only the cluster files of the Targets text (`secrets/targets`). Your hosts trust the old key, so keep it. Do one of these before you start the new version:

- Copy `secrets/ca_key` to `keys/ssh_ca` on the state volume (mode 0600, owned by `AJA_UID`). Remove `ca_key_file` from `config.json`.
- Or keep the `./secrets:/etc/aja-secrets:ro` mount and the `ca_key_file` line.

If the key is missing, the server does not start. It does not make a new key for an installation that has state.

## Change the settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `AJA_PORT` | `8740` | The port on `127.0.0.1`. |
| `AJA_TAG` | `0.7.0` | The image tag. <!-- x-release-please-version --> |
| `AJA_IMAGE` | `ghcr.io/ajahq/aja-server` | The image repository. Override it to use your own registry. |
| `AJA_UID`, `AJA_GID` | `1000` | The user and group of the container. Set them to your own IDs. |

The default `AJA_IMAGE` is the image of the project on the GitHub Container Registry. Override it when you cannot pull from it.

If you change `AJA_PORT` after the first start, change `public_url` in `config.json` to match.

## Edit the config

The example config has the server settings only. The access model is three texts on the state volume: `people.aja`, `targets.aja` and `rules.aja`. The starter texts have one placeholder host. Before you use aja for real:

1. Replace the address and the `host_keys` of the host in `targets.aja` with your own host.
2. Run `docker compose restart aja`.
3. Join an agent with `aja enroll` and the label `demo`. An owner approves it. `/docs/get-started` (served by aja) shows the commands.

The pages `/docs/add-ssh-host` and `/docs/connect-agent` (served by aja) describe the fields. A normal join has no `aja join` command: that command is for agent pools. Change the rules in the aja web interface. Edit `people.aja` and `targets.aja` on the state volume, and restart aja.

## Use a host name other than localhost

Do not put a plain `http://` address on a network. A passkey works only in a secure context. For any host name other than `localhost`, put an HTTPS reverse proxy in front of the container. Then set `public_url` and `rp_id` in `config.json` to the HTTPS address and its host name.

## Back up

The state is on the named volume `aja-state`. Back up this volume. Protect the backup like the keys: it contains the keys, the personal ntfy tokens, the webhook URLs and secrets, and the fleet keys.

## Stop and remove

```bash
docker compose down        # stops the containers, keeps the state volume
docker compose down -v     # also removes the state volume
```

Removing the volume deletes the passkeys, the three texts and the audit log.

## Check the files

A Go test (`internal/config/compose_test.go`) loads `config.example.json` with the server config loader and compiles the three `*.example.aja` files together. The files cannot drift from what the server accepts.
