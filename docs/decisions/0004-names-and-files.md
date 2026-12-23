# 0004. One name per app: prefix, files, directories and containers follow it

- Status: Accepted
- Date: 2026-12-22
- See also: [0005](0005-panel-state-in-a-database.md), the state folder when the panel has several replicas

## Context

By 2026-12-21 the eight apps built on goweb had the same shape (0002, 0003) but not the same
names. Three env prefixes were left over from an older name (`UPDATES_` in registra, `VIGIA_` in
monitora, `VIGIA_ONE_` in centraliza); one app still lived in `/etc/cve-watch` with containers
`cve-watch-*`; the env files were called `ajuda.env`, `registra.env`, `web.env`,
`web-gcn.env`, `watch.env` or just `env`; the settings folder was `config/` in two apps and
`conf/` in the rest; the providers file sat in four different places; and the container saw
the settings at `/config/…`, `/etc/<app>/…` or `/config/conf/…`. Each difference is small, and
each one costs a look at the setup script before any change.

## Decision

`<app>` is the repository's name (`registra`, `monitora`...). Everything else is derived from it.

| What | Name |
|---|---|
| env prefix | `<APP>_` (upper case, `-` as `_`); the one shared name is `VIGIA_CENTRAL_TOKEN` (the central platform's token, the same in every app) |
| settings file | `<app>.yaml` (never another app's or the product's name) |
| providers file | inline under the settings file's sign-in (the template, 0002), or, when an app keeps them apart, `auth.yaml` next to it (`/config/auth.yaml`; no secrets in it: `*_env` names them) |
| host folder | `/etc/<app>/` |
| settings folder | `/etc/<app>/config/` holding `<app>.yaml` and `auth.yaml`, mounted read-only, as a folder, at `/config` |
| in the container | `<APP>_CONFIG=/config/<app>.yaml`; `sign_in.providers_file: /config/auth.yaml` |
| secrets, one file per process | `/etc/<app>/panel.env` (the panel), `/etc/<app>/worker.env` (the worker: its sealing key, its tokens) |
| database DSN | `/etc/<app>/db.env`; when the panel and the worker reach the database at different addresses, `panel-db.env` and `worker-db.env` |
| the panel's sign-in database, if apart from the files (0005) | `/etc/<app>/auth-db.env` |
| state | `/var/lib/<app>/` on a server (`./data/<app>` with compose), mounted at `/data` |
| containers | `<app>` (the panel), `<app>-worker`, `anubis-<app>`; on a server the docker network is `<app>` (compose names its own) |
| in the repository | `config.example.yaml`, `auth.example.yaml` (only when the providers live apart), `panel.env.example`, `worker.env.example`, and compose's own `.env.example` (image, port, database password); compose mounts `./config:/config:ro` |

- **Env files hold only secrets and bootstrap** (0003). Bootstrap is what the process needs
  before it reads the file, or what differs between two runs of the same file: `<APP>_LISTEN`,
  `<APP>_DATA_DIR`, `<APP>_DB`, `<APP>_CONFIG`, and an app's own (e.g. `<APP>_LOG` when the
  host and the container write the log to different places).
- **A sealing key is made once and kept.** A setup script never makes a new one when one
  exists: when it writes `worker.env` it carries the key's line over as it is, checks it is in
  the new file before the `mv`, and stops if the old file has no key. A new key leaves every
  sealed secret unreadable. Renaming the file moves it (`mv`).
- **A renamed prefix keeps the identity.** Cookies, the API token prefix, the session, user and
  token files, the TOTP key derivation and database names stay what they were, pinned by a test
  that is written before the rename and passes unchanged after it. Only the variables move.
  The old names refuse start with the new one (`UPDATES_SECRET is no longer read: rename it to
  REGISTRA_SECRET`), as 0003 does for settings.
- **An app on the host, not in a container** (monitora's runner, run by cron as its user) keeps
  the same layout under that user's home: `~/<app>/config/<app>.yaml`, `~/<app>/worker.env`.
- **The state folder is the panel's; the worker mounts none.** `/var/lib/<app>` holds the
  panel's local accounts, API tokens and revoked sessions. The worker keeps its state in the
  database and runs with tokens of its own (forges, Mastodon, ssh keys), so it never mounts a
  folder where it could write the panel's accounts. A worker that must keep files gets
  `/var/lib/<app>-worker`, and the panel never mounts that one. (22/12: atualiza's page and
  rastreia's worker shared a writable folder with the accounts in it; both fixed.)

## Consequences

- One look at an app's name says where everything is; setup scripts differ only in what the
  app does.
- Moving an app to these names is one breaking release when the prefix or the file name
  changes, and a setup-script change otherwise (move the files, change the mounts and the
  paths in the YAML together).
- A new app starts with these names (`new.sh`); a second process (a worker, an invites
  service) gets its own `<process>.env`, never a share of the panel's.
