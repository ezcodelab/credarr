<p align="center">
  <img src=".github/assets/credarr-logo.png" alt="Credarr" width="360">
</p>

<h3 align="center">Audit and rotate API keys across your self-hosted stack</h3>

<p align="center">
  <a href="https://github.com/ezcodelab/credarr/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/ezcodelab/credarr/ci.yml?label=CI&logo=githubactions&logoColor=white" alt="CI"></a>
  <a href="https://github.com/ezcodelab/credarr/releases"><img src="https://img.shields.io/github/v/release/ezcodelab/credarr?logo=github&logoColor=white" alt="Release"></a>
  <a href="https://github.com/ezcodelab/credarr/pkgs/container/credarr"><img src="https://img.shields.io/badge/ghcr.io-ezcodelab%2Fcredarr-blue?logo=docker&logoColor=white" alt="Container image"></a>
  <a href="https://github.com/ezcodelab/credarr/blob/main/LICENSE"><img src="https://img.shields.io/github/license/ezcodelab/credarr" alt="License"></a>
</p>

<p align="center">
  <img src=".github/assets/apps.png" alt="Credarr Apps console" width="1000">
</p>

## Overview

Credarr maps each API key to the service that issues it and every app that holds
a copy. It audits those copies over the service's own API and rotates the keys
it can prove. The console and the CLI use one engine, so they report the same
findings and refuse the same rotations.

## Features

### Audit

- Map a credential to its issuer and to every declared copy.
- Compare every readable copy over the service API. Report `match`, `live`,
  `drift`, `manual`, `unverifiable` and `missing` in their own words.
- Read no config files, host binds or data volumes.

### Rotate

- Plan before writing. The planner refuses a rotation it cannot finish, and
  preflight runs before anything is minted.
- Rotate the key, write and verify each holder, then revoke the old key last.
- Resume or abandon an interrupted run. Credarr never reruns one by itself.
- Opt for auto-rotation per credential. It runs only on a clean audit, and a
  manual copy is named in the notification instead of blocking the stack.

### Operate

- Apps, app detail, Activity, rotation plans, notifications and import/export
  in one console.
- Encrypt values with AES-256-GCM under a per-version key. Values are write-only
  except for an audited Reveal.
- Deliver values to compose stacks through an optional mTLS agent. Docker stays
  on the agent and never enters the console.
- Back up the database and the key encryption key into one encrypted file.
- Notify ntfy, webhook, Discord, Telegram and SMTP.

## Getting Started

### Requirements

- A Docker host with network access to the services you want to audit.
- A URL and an API key per service.
- A local filesystem for `/config`. SQLite WAL and POSIX locks do not survive
  NFS or an Unraid user share.
- A supervisor that restarts Servarr apps. Credarr calls the app's
  `/system/restart` endpoint, which makes the process exit. The LinuxServer s6
  images start it again. A bare process with no supervisor stays down. See
  [Operating](docs/OPERATING.md#servarr-own-key-rotation).
- Python 3.11+ for the CLI, or Node 24+ to build the console from source.

### Production

```yaml
services:
  credarr:
    image: ghcr.io/ezcodelab/credarr:latest
    container_name: credarr
    restart: unless-stopped
    ports:
      - "8080:8080"
    environment:
      PUID: "1000"
      PGID: "1000"
      TZ: Etc/UTC
      CREDARR_AUDIT_INTERVAL: "3600"
    volumes:
      - ./config:/config
```

Save the file as `compose.yaml` and run `docker compose up -d`. Behind TLS, set
`CREDARR_EXTERNAL_URL=https://credarr.example.com` before the first start. The
`https` scheme enables secure cookies. Leave it unset for plain HTTP.

Pin `ghcr.io/ezcodelab/credarr:2.0.0` for a fixed version. The console and agent
images publish the same tags.

### First run

1. Open `http://localhost:8080` and set the admin password.
2. Select **Add app**, choose the service, enter its URL and API key, then
   select **Connect**.
3. Select **Run audit**. The app row shows `match`, `drift`, `live`, `manual`,
   `unverifiable` or `no copies`.
4. Open the app to inspect every copy or plan a rotation.

### Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `PUID` / `PGID` | `1000` | User and group the app runs as. |
| `TZ` | `Etc/UTC` | Timezone for logs and console timestamps. |
| `CREDARR_CONFIG_DIR` | `/config` | Directory that holds `app.db`. |
| `CREDARR_AUDIT_INTERVAL` | `3600` | Initial seconds between audits. A saved setting wins. |
| `CREDARR_EXTERNAL_URL` | unset | Public URL. An `https` value enables secure cookies. |
| `CREDARR_SECURE_COOKIES` | unset | Set to `1` behind HTTPS. |
| `CREDARR_AGENT_PORT` | `8443` | mTLS listener port for agents. `0` disables it. Publish the same port on the console. |
| `CREDARR_AGENT_HOSTNAME` | unset | Name agents use for the console. Required for a remote agent and added to the listener certificate. |
| `CREDARR_AGENT_SANS` | unset | Extra names for the listener certificate, comma-separated. |
| `CREDARR_VAULT_TREE` | unset | Shared delivery tree. Required before creating a sync target. Mount the same directory into the agent. |
| `CREDARR_VAULT_TREE_KEY` | `<config>/vault-tree.key` | Key file for the shared tree. Keep it outside the tree. Credarr creates it when the tree is set. |
| `CREDARR_AGENT_CA_CERT` | unset | Bring-your-own CA certificate. Pair it with the key. Credarr creates one when unset. |
| `CREDARR_AGENT_CA_KEY` | unset | Key for the brought CA. |
| `CREDARR_DOCKER_URL` | unset | Optional read-only Docker API for discovery. Never mount the raw socket. |

### What Credarr creates

With the default listener and no brought CA, the first start creates
`/config/app.db`, `/config/credarr.yaml`, `/config/credentials.yaml`,
`agent-ca.crt`, `agent-ca.key`, `agent-server.crt` and `agent-server.key`. When
`CREDARR_VAULT_TREE` is set, it also creates `vault-tree.key` beside the
database. The admin account exists only after you set the password in the
browser.

`credentials.yaml` is an empty manifest for the CLI and export. The console's
topology lives in `app.db`.

### What you provide

- Service URLs and API keys. Add them in the console or import a manifest.
- `CREDARR_AGENT_HOSTNAME` for any agent that reaches the console by name.
- `CREDARR_VAULT_TREE` and the directory mounted at that path, if you use
  delivery.
- An enrollment token for each agent.
- The agent stack: the socket proxy, the stacks it may write, and the
  `CREDARR_AGENT_CA` and `CREDARR_VAULT_TREE_KEY` secrets.

### Docker delivery agent

Audit and rotation work without an agent. The optional agent delivers rotated
values to a Docker host; it updates a stack's env file or restarts declared
services, and the console never receives a Docker socket.

```yaml
services:
  credarr-agent:
    image: ghcr.io/ezcodelab/credarr-agent:latest
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs:
      - /tmp
    environment:
      CREDARR_AGENT_SERVER: https://credarr.example.com:8443
      CREDARR_AGENT_ALLOWED_ROOT: /stacks
      DOCKER_HOST: tcp://socket-proxy:2375
    secrets:
      - CREDARR_AGENT_CA
      - CREDARR_VAULT_TREE_KEY
    depends_on:
      socket-proxy:
        condition: service_healthy
    networks:
      - docker_api
    volumes:
      - ./agent/state:/var/lib/credarr-agent
      - ./vault:/vault:ro
      - /srv/stacks:/stacks

  socket-proxy:
    image: lscr.io/linuxserver/socket-proxy:latest
    restart: unless-stopped
    security_opt:
      - no-new-privileges:true
    read_only: true
    tmpfs:
      - /run
    healthcheck:
      test: ["CMD-SHELL", "wget --no-verbose --tries=1 --spider http://localhost:2375/_ping || exit 1"]
      interval: 10s
      timeout: 3s
      retries: 3
      start_period: 10s
    networks:
      - docker_api
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    environment:
      - CONTAINERS=1
      - IMAGES=1
      - NETWORKS=1
      - VOLUMES=1
      - INFO=1
      - VERSION=1
      - PING=1
      - POST=1
      - ALLOW_START=1
      - ALLOW_STOP=1
      - EVENTS=0

secrets:
  CREDARR_AGENT_CA:
    file: ./config/agent-ca.crt
  CREDARR_VAULT_TREE_KEY:
    file: ./config/vault-tree.key

networks:
  docker_api:
    internal: true
```

Before starting this stack, publish `8443` on the console and set
`CREDARR_AGENT_HOSTNAME` and `CREDARR_VAULT_TREE=/vault`. Copy `agent-ca.crt`
(the public CA, never `agent-ca.key`) and `vault-tree.key` from the console's
`/config` volume into `./config`, point `./vault` at the console's vault
directory, set `/srv/stacks` to the compose root the agent may write, then
enroll the agent in Settings > Agents & sync. The reason for each proxy option
is in [Sync](docs/SYNC.md#socket-proxy-permissions).

## CLI

```sh
pip install .
credarr targets
credarr audit
credarr rotate prowlarr_api_key
credarr rotate prowlarr_api_key --apply
```

Use `pip install -e ".[dev]"` for a development install. The CLI reads
`credarr.yaml`. The console keeps its topology in `app.db` and needs no manifest.

## Development

You need Python 3.11+, Node 24+ and Docker for the container tests.

```sh
make install
make serve      # console on http://127.0.0.1:8080
make ui-dev     # Vite dev server against the console
make check      # lint, Python tests, UI tests and UI audit
make ui-smoke   # build the console and drive it in Chromium
```

See [`docs/CONTRIBUTING.md`](docs/CONTRIBUTING.md) for conventions and the merge
gate.

## Documentation

- [Concepts](docs/CONCEPTS.md): holder map, audit statuses, classes and exit codes.
- [Operating](docs/OPERATING.md): audits, rotation, values, agents and backups.
- [Security](docs/SECURITY.md): threat model, crypto and key lifecycle.
- [Sync](docs/SYNC.md): agent enrollment, targets and the shared tree.
- [Services](docs/SERVICES.md): measured per-service coverage.
- [All documentation](docs/README.md)
- [Changelog](CHANGELOG.md)

## Support

Read the documentation before opening an issue. Bug reports and feature
requests go to [GitHub Issues](https://github.com/ezcodelab/credarr/issues).
Do not paste real API keys or hostnames into an issue.

## License

Apache-2.0. See [LICENSE](LICENSE).
