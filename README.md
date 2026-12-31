# valida


valida runs [nuclei](https://github.com/projectdiscovery/nuclei) against your own apps, each on
its day and hour, gently enough to bring nothing down, and keeps track of what it found. For
whoever runs a handful of services and wants to know what a stranger would see in them.

## Made for agents

> **The goal of valida is to be used by an agent, through the API.** The web panel is information
> for people. The API is for automation and, above all, for the agent that does the work with you.

1. **The agent reads** the findings (`GET /api/v1/findings`).
2. **It plans:** confirms each one and writes the plan to fix it.
3. **You approve** the plan, or change it.
4. **It carries out** the approved plan on your machines, with its own access, and checks the
   result.

A first request: *"Confirm the open findings and write the plan to fix the real ones."*

The setup is ready to use in [open/vigia/agente](https://gitlab.gutocarvalho.net/open/vigia/agente): SSH keys, vault, work rules, a skill
and the [guide](https://gitlab.gutocarvalho.net/open/vigia/agente/-/blob/main/docs/guide.md) ([português](https://gitlab.gutocarvalho.net/open/vigia/agente/-/blob/main/docs/guide.pt.md)).

## Contents

- [Made for agents](#made-for-agents)
- [How it works](#how-it-works)
- [A scan, step by step](#a-scan-step-by-step)
- [Container images](#container-images)
- [Install](#install)
- [API](#api)
- [Architecture](#architecture)
- [Testing and security](#testing-and-security)
- [Development](#development)
- [Metrics and logs](#metrics-and-logs)
- [License](#license)

## How it works

valida has a **panel** (pages in Portuguese and English: the browser's language, or the PT/EN
links), an **API** under `/api/v1` for scripts and agents, a **worker** that queues the scans that
are due, and a **scanner**, a separate image with nuclei in it, that does them one at a time. People sign in with local accounts, or with
Mastodon or OpenID Connect providers listed in the config file; each has a level:

| Level | Sees and does |
|---|---|
| `viewer` | the targets, the scans and the findings |
| `editor` | scans now, tests a connection, stops, pauses, accepts a risk |
| `admin` | adds and changes targets and profiles, and manages the local accounts (`/admin/users`) |

Release notes are at `/release-notes` (and `/release-notes.json`).

The panel shows the running version at the top and, in the footer, where it runs. Once a day it looks
up the latest one in the public repository and registry and tells the administrators, on the page,
when there is a new version. Nothing about the installation is sent; `updates.check: false` in
`valida.yaml` turns it off.

## A scan, step by step

A **target** is an app: its address, the weekdays and the hour, and a **profile**, which says how
hard to push (requests per second, tests at the same time, a time limit, which severities). When
the app runs beside valida, the target can also have an **internal address** (`service:port`): the
requests carry the app's real name but go straight to the service, not through the WAF.

1. **When.** Scheduled scans start and end inside `scan.window` (01:00–06:00 by default). One that
   cannot start in time is written down as missed and waits for its next day; it is never run late.
   Only one scan runs at a time. By hand it can be any hour, after saying so.
2. **How hard.** The profile, held to the ceilings in the config file. The kinds of test that may
   hurt an app (`dos`, `intrusive`, `fuzz`, `bruteforce`, default passwords) never run, whatever the
   settings.
3. **The brake.** Before the scan valida measures how fast the app answers; during it, it asks again
   every 5 seconds. Three slow or failed answers in a row stop the scan at once.
4. **Whether it counts.** A scan that was braked, ran out of time, sent too little or was mostly
   turned away does not count: what it found is kept, but what it did not find proves nothing, and
   no finding is closed because of it.
5. **Findings.** One stays open until a scan that counts ran the same test and no longer matched.
   Somebody can accept the risk, with a reason and until a date. Only the test's name, its severity
   and the path are kept: never the request or the answer, which may hold secrets.

Scan only what is yours: a target's address must be in `targets.domains`, and its internal address
under `targets.internal` ([decision 0006](docs/decisions/0006-scan-without-hurting.md)).

## Container images

Two images in our public registry, the panel and worker (`valida`) and the scanner with nuclei
(`valida-scanner`); pulling needs no account. The compose file already uses them. Run both on the same
version.

```bash
docker pull registry.gutocarvalho.net/images/valida:latest
docker pull registry.gutocarvalho.net/images/valida-scanner:latest
```

| Tag | Moves? |
|---|---|
| `X.Y.Z-BUILD` | Never. Pin this one in production. |
| `X.Y.Z` | To the newest build of that version. |
| `latest` | On every build. |

Built for linux/amd64 and linux/arm64. All tags: [valida](https://gitlab.gutocarvalho.net/images/valida/container_registry) and [valida-scanner](https://gitlab.gutocarvalho.net/images/valida-scanner/container_registry).

## Install

> **Want the whole stack?** [instala](https://gitlab.gutocarvalho.net/open/vigia/instala) puts the central panel, the sign-in and the modules you
> choose on one machine with a few commands; this section installs valida on its own.

valida is made and tested for containers: Docker Compose, described here, or
[Kubernetes](#on-kubernetes). Running it outside one is not recommended.

### 1. What you need

- Docker with compose, and an address behind HTTPS for valida (e.g. `valida.example.org`): the
  sign-in cookies need it.

```sh
git clone https://gitlab.gutocarvalho.net/open/vigia/valida.git valida && cd valida
cp .env.example .env                 # the database password, image and port (compose reads it)
cp panel.env.example panel.env       # the panel's two secrets
cp worker.env.example worker.env     # the worker's: none unless it reports to vigia
cp scanner.env.example scanner.env   # the scanner's: its token, made in step 3
mkdir -p config && cp config.example.yaml config/valida.yaml
```

Fill `.env` (`openssl rand -hex 24`) and `panel.env` (two different `openssl rand -hex 32`).
`worker.env` can stay all comments; compose needs the file to exist. On a server the same files
sit in `/etc/valida/` (`config/` holding `valida.yaml`, mounted read-only at `/config`), the
layout of [decision 0004](docs/decisions/0004-names-and-files.md).

### 2. The config file

Everything valida does is set in `config/valida.yaml` (commented in
[`config.example.yaml`](config.example.yaml)): `base_url`, the language and look, the time zone,
your proxy's address, and who signs in (`auth:`). Unknown keys are refused, and secrets are
never in it: a key ending in `_env` names the variable holding the value (put it in `panel.env`,
or `worker.env` when the worker uses it),
a name of its own: not one of valida's variables and not one another key names.
valida reads the file again every minute; a file that doesn't parse is refused and the last good
one stays in use.

The environment (`panel.env`, `worker.env`, and what `docker-compose.yml` sets) holds only
secrets and what valida needs before it can read the file: `VALIDA_LISTEN`, `VALIDA_DATA_DIR`,
`VALIDA_DB`, `VALIDA_CONFIG`, `VALIDA_SECRET`, `VALIDA_AUTH_KEY` and the variables your `*_env` keys
name. A
variable that used to hold a setting (`VALIDA_LANG`, `VALIDA_FAMILY`, `VALIDA_BASE_URL`,
`VALIDA_TRUSTED_PROXIES`, goweb's `VALIDA_AUTH`, `VALIDA_TOTP_LEVEL`...) stops valida at start with
a message naming the key to use instead ([decision 0003](docs/decisions/0003-env-only-secrets.md)).

### 3. Start

```sh
docker compose up -d
docker compose logs valida            # "valida X listening on :8080"
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/readyz     # "not ready" while the database is down
docker compose exec valida /valida user add ana admin   # prints a password; admins set up TOTP
docker compose exec valida /valida token add scanner --days 365 --scope scan:run   # into scanner.env
docker compose up -d valida-scanner
```

Point your reverse proxy at `127.0.0.1:8080`, open `base_url` and sign in.

### On Kubernetes

[`deploy/k8s.yaml`](deploy/k8s.yaml) has the panel, the worker and the scanner, with their probes: `startupProbe`
and `livenessProbe` on `/livez`, `readinessProbe` on `/readyz`. Its first lines list the ConfigMap
and the Secrets it expects. Two replicas of the panel, with the accounts in the database (below), one worker and one
scanner. The scanner needs a NetworkPolicy of its own: out to the panel, DNS and the services it scans,
nothing else.

**Outside a container: not recommended.** valida is made and tested for containers, with Docker
Compose or Kubernetes. `go build -o valida .` gives a binary for development; as an installation
it is not tested, and the container's isolation (read-only, no privileges) is lost.

### Several replicas

The panel can run more than once when nothing it needs is in `/data`. Give it a PostgreSQL role
of its own, so the worker cannot touch the accounts, and set `VALIDA_AUTH_DB` in the panel's
environment only:

```sql
CREATE ROLE valida_auth LOGIN PASSWORD '...';
GRANT CONNECT ON DATABASE valida TO valida_auth;
\c valida
CREATE SCHEMA auth AUTHORIZATION valida_auth;
ALTER ROLE valida_auth SET search_path = auth;
```

`VALIDA_AUTH_DB=postgres://valida_auth:...@postgres:5432/valida?sslmode=disable`. At the first start,
with `/data` still mounted, valida takes in the accounts, tokens and ended sessions it finds there;
from then on it uses only the database. The files stay as they were: going back to them brings
back an account disabled or a token revoked since. The worker stays at one.

### Upgrading

In production pin the immutable `X.Y.Z-BUILD` tag in `.env` (`VALIDA_IMAGE`); to upgrade, change
it to the new release (see [CHANGELOG](CHANGELOG.md)) and run
`docker compose pull && docker compose up -d`. valida migrates its tables at start.

## API

Everything the panel shows is under `/api/v1`, on goweb's API standard. The contract is at
`/api/v1/openapi.json` and explained on `/api-docs`.

**Tokens.** Signed in, make a read token on `/api-docs` (1, 7 or 30 days). A token that writes is
made on the server, printed once:

```sh
docker compose exec valida /valida token add my-script --days 30 --scope read --scope targets:write
docker compose exec valida /valida token list
docker compose exec valida /valida token revoke <id>
```

| Route | Needs | What |
|---|---|---|
| `GET /api/v1/health` | token | database, worker, scanner and config file |
| `GET /api/v1/summary` | token | the dashboard's numbers |
| `GET /api/v1/targets` | token | the targets, their last scan and open findings |
| `PUT /api/v1/targets/{name}` | `targets:write` | add a target, or replace it whole |
| `DELETE /api/v1/targets/{name}` | `targets:write` | delete it with its history |
| `POST /api/v1/targets/{name}/rounds` | `targets:write` | scan now |
| `GET /api/v1/rounds` | token | the scans, newest first (`target`) |
| `GET /api/v1/findings` | token | the findings, worst first (`state`, `target`, `severity`) |
| `POST /api/v1/scanner/...` | `scan:run` | the scanner's own |

```sh
curl -s -H "Authorization: Bearer $TOKEN" https://valida.example.org/api/v1/findings?severity=critical
```

## Architecture

```
browser ──HTTPS──▶ reverse proxy ──▶ valida (panel + API) ──▶ PostgreSQL (or a SQLite file)
                                       ▲     valida worker ──▶ same database (what is due, what was lost)
                                       │
                              valida scan (nuclei; one token, no database) ──▶ the targets
config/valida.yaml ──▶ all three, at /config/valida.yaml
```

Go, one static binary, server-rendered pages without inline code, shared code from
[goweb](https://gitlab.gutocarvalho.net/open/base/goweb) (sign-in, API, tokens, jobs, config,
database) and the look from [open/base/ui](https://gitlab.gutocarvalho.net/open/base/ui).

**Where data lives.** The database holds the targets, the profiles, the scans, the findings, the worker's schedule and
queue, and the last good copy of the config file. The data directory (`/data`) holds the local
accounts (`users.json`), the API tokens (`tokens.json`, hashed) and the sessions ended by
sign-out (`sessions.json`). With `VALIDA_AUTH_DB` they are in the
database instead. Why the config is one file: [decision 0002](docs/decisions/0002-yaml-first-config.md); why the environment holds only secrets: [0003](docs/decisions/0003-env-only-secrets.md); the names of the files and folders: [0004](docs/decisions/0004-names-and-files.md).

**Reporting to vigia** (optional, off by default): with `vigia_central` in the config file the
worker sends each finished scan to the family's central platform, outbound only (its token,
`VIGIA_CENTRAL_TOKEN`, in `worker.env`): the target's name, whether the scan counts and how many
findings are open, never an address, a test or a path
([decision 0008](docs/decisions/0008-reporting-to-vigia.md)). With `panel: false` the installation is headless.

## Testing and security

GitLab CI runs on every push: `go vet`, a `gofmt` check, the tests on SQLite and again on
PostgreSQL, govulncheck, and the shared security stage (betterleaks, govulncheck and trivy block;
gosec, semgrep, hadolint, yamllint, shellcheck and poutine inform). The image is published only
from `main`. The tests run the real routes, templates and sign-in: security headers on every
response and no inline code in any page, sign-in and CSRF on the forms, tokens and scopes on the
API, the contract against the routes, the config file's reloading and last good copy, the hours
for scans, one scan at a time, a scanner that disappears, when a finding closes, and accounts that
take their tokens with them when removed. `tools/smoke.sh <scanner image>` runs the real nuclei
against throwaway containers, a target that dies halfway included.

The panel and the worker's image is distroless, runs as nonroot with a read-only filesystem and no capabilities.

**What is inside: the SBOM.** Each image carries the list of the packages and Go modules in it (SPDX), one per
platform, attached in the registry. To read it without pulling the image:

```sh
docker buildx imagetools inspect registry.gutocarvalho.net/images/valida:latest \
  --format '{{json (index .SBOM "linux/amd64").SPDX}}' > valida.spdx.json
```

`trivy sbom valida.spdx.json` lists the vulnerabilities known today in the Go modules. For the packages of the base
image too, scan the image itself: `trivy image registry.gutocarvalho.net/images/valida:latest`.
The scanner has its own, under `images/valida-scanner`.

Report a vulnerability to contato@gutocarvalho.net, not in a public issue.

## Development

[AGENTS.md](AGENTS.md) is the guide for changing valida, by hand or with a coding agent: the
commands, a map of the code and the rules a change must keep, with the tests that guard each one.
Costly choices are in [docs/decisions/](docs/decisions/).

## Metrics and logs

The pages link to [Relata](https://relata.gutocarvalho.net), to report a problem or ask for a feature: plain links with
the app's name and version, and nothing is sent until a click. `feedback.show: false` takes them off, `feedback.url` names
another Relata.

With `metrics.listen` set in `valida.yaml` (`127.0.0.1:9090`; in a container `":9090"`), the panel answers `GET /metrics` on that port, in the Prometheus text
format: `http_requests_total` and `http_request_duration_seconds` by route pattern,
`app_health_status` (each check of `/api/v1/health`: 0 ok, 1 degraded, 2 down),
`app_health_last_ok_timestamp_seconds`, `app_info`. It asks for no token: publish the port on
127.0.0.1 only and never forward it from the reverse proxy.

The log is one JSON object per line on stderr, plain text on a terminal.

## License

MIT. See [LICENSE](LICENSE).
