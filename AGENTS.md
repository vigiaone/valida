# AGENTS.md — valida


valida is one Go binary on [goweb](https://gitlab.gutocarvalho.net/open/base/goweb): a panel
(server-rendered pages in pt and en, sign-in), a JSON API, a worker, one YAML config file, and
PostgreSQL or SQLite. It schedules nuclei scans of our own apps; a third process, `valida scan`,
runs them from an image of its own.

## Commands

```sh
gofmt -l .                  # must print nothing
go vet ./...
go test -p 1 ./...          # SQLite (the build is CGO_ENABLED=0)
CGO_ENABLED=1 go test -p 1 -race -shuffle=on ./...   # what CI's go:race job runs (ci-templates go-test.yml)
# the same on PostgreSQL (CI runs both); locally, a throwaway server:
#   docker run -d --name pg -e POSTGRES_HOST_AUTH_METHOD=trust -p 127.0.0.1:55432:5432 postgres:17-alpine
GOWEB_TEST_BACKEND=postgres GOWEB_TEST_POSTGRES='postgres://postgres@127.0.0.1:55432/postgres?sslmode=disable' go test -p 1 ./...
go install golang.org/x/vuln/cmd/govulncheck@v1.11.0 && "$(go env GOPATH)/bin/govulncheck" ./...
~/storage/bin/sec-check .   # the CI security gates, locally
docker build --build-arg BUILD=local -t valida:local .
docker build --build-arg BUILD=$(date +%s) -f Dockerfile.scanner -t valida-scanner:local .
tools/smoke.sh valida-scanner:local   # the real nuclei against throwaway containers, ~4 min
```

Run it locally (SQLite in `./data`, a local account):

```sh
mkdir -p config && cp config.example.yaml config/valida.yaml   # gitignored
export VALIDA_CONFIG=config/valida.yaml VALIDA_SECRET=$(openssl rand -hex 32) VALIDA_AUTH_KEY=$(openssl rand -hex 32)
go run . user add ana editor                 # prints a password; TOTP from admin up
go run . &                                   # the panel on :8080
go run . worker                              # the jobs
```

## Map

| File | What it holds |
|---|---|
| `main.go` | commands (serve, `worker`, `scan`, `user`, `token`, `-healthcheck`), the HTTP server with its timeouts, graceful shutdown |
| `config.go` | the environment (listen, data dir, DB, config path) and `valida.yaml`: strict decode, defaults, checks, the Reloader with the last good copy, the sign-in built from the file |
| `store.go` | PostgreSQL or SQLite, the app's migrations then goweb's (jobs, confkit) then the optional parts' |
| `targets.go` | targets and profiles: what the file allows (`checkTarget`, `checkProfile`), the SQL |
| `slots.go` | the window and the weekly slots, pure functions |
| `rounds.go` | the queue: plan, claim, progress, finish, sweep, prune (decision 0007) |
| `findings.go` | when a finding opens, closes, comes back or is accepted |
| `views.go` | what the pages and the API share: a target with how it stands, the dashboard, scan now |
| `scanner.go` | `valida scan`: claim, heartbeat, hand in |
| `internal/wire/` | what the panel and the scanner say to each other |
| `internal/scan/` | one round: the relay (`relay.go`), the brake (`brake.go`), nuclei and whether the round counts (`scan.go`) |
| `server.go` | routes, security headers, panic recovery, page rendering, error pages, `/api-docs` |
| `pages.go` | every page (forms behind `Require` + `CSRF`); `templates/parts.html` has the tables they share |
| `api.go`, `openapi.yaml` | `/api/v1` on goweb's `api.Router`: health, summary, targets, rounds, findings, the scanner's three routes; the contract, embedded |
| `metrics_test.go` | `/metrics` (goweb `metrics`, its decision 0018): only on the `metrics.listen` listener, never on the app's port; labels are route patterns and check names, never a path. `newMetrics` and `health` are beside the health route; `logkit.Init` in the server and worker modes makes the log JSON |
| `worker.go` | `valida worker`: every tick: sweep, plan, report; goweb's `jobs.Runner` for the daily cleanup |
| `report.go` | reporting to vigia and headless mode, off by default; removable (see rule 12) |
| `i18n.go` | every text in pt and en; language from `?lang=`, cookie, Accept-Language, the file's `lang` |
| `version.go` | version `X.Y.Z-BUILD` from `VERSION` + CI build number; releases from `CHANGELOG.md` |
| `internal/relnotes/` | copy of open/gcn/relnotes (update with its `sync.sh`, never by hand) |
| `templates/` | `base.html` (head/foot), one file per page, `error.html`; the API page is goweb's |
| `assets/` | `style.css` and `fonts/` (copies from open/base/ui, never edited here), `valida.css` (ours) |
| `*_test.go` | `testdb_test.go` (the test database and the signed-in fixture), one test file per area |
| `config.example.yaml`, `.env.example` (compose's), `panel.env.example`, `worker.env.example`, `docker-compose.yml`, `Dockerfile` | how it runs (README > Install); names from decision 0004; change them with the README |
| `Dockerfile.scanner`, `scanner.env.example`, `tools/smoke.sh` | the scanner's image, its environment and its real test |
| `deploy/k8s.yaml` | the example for Kubernetes: panel, worker, scanner, the three probes (rule 21), to copy into the repository that deploys |
| `.gitlab-ci.yml` | shared security stage + tests on both databases + image build on `main` |
| `docs/decisions/` | decisions that are expensive to change (0002: YAML-first config; 0003: the environment holds only secrets and bootstrap; 0004: one name per app, the files and folders; 0006: scanning without hurting; 0007: the scanner apart, one round at a time; 0008: what goes to vigia) |

## Rules a change must keep

Each rule: what, the goweb decision behind it, the best example among our apps.

1. **Shared code comes from goweb, never copied** (goweb 0002, 0006). Sign-in, API shape, tokens,
   jobs, config, database helpers: `go get gitlab.gutocarvalho.net/open/base/goweb@vX`. A fix
   goes to goweb first, then `go get` here. The look is the exception: copied from open/base/ui.
2. **Settings come only from the file; the environment holds only secrets and bootstrap**
   (goweb 0011, here 0002 and 0003; monitora, rastreia). Every setting in `valida.yaml`, decoded
   strictly, with no environment fallback. The environment holds `VALIDA_LISTEN`,
   `VALIDA_DATA_DIR`, `VALIDA_DB`, `VALIDA_AUTH_DB`, `VALIDA_CONFIG` (`bootstrapEnv`), `VALIDA_SECRET`,
   `VALIDA_AUTH_KEY` and the variables `*_env` keys name, nothing else. A variable that held a
   setting (`VALIDA_LANG`, `VALIDA_BASE_URL`, goweb's `VALIDA_TOTP_LEVEL`...) is listed in
   `retiredEnv` with its key and refuses start, naming both, never the value
   (`TestRetiredEnvRefused`). A secret only as a `*_env` variable name, resolved where it is used
   (`confkit.Env`), never in an error; the key may rename a secret's variable but is refused when
   it names one of the app's fixed variables or one another key names (`checkEnvKeys`,
   `TestEnvKeys`). A changed file is reloaded; a broken one is refused and the last good one
   stays, across restarts (`TestReload`). New keys: in `fileConfig`, checked in `parseConfig`, in
   `config.example.yaml` (`TestConfigFile` parses it), live or in `restartOnly`; never a new
   variable. Moving an old setting out of the environment: add its name to `retiredEnv`.
3. **Both databases** (goweb 0010; registra `store.go`). `VALIDA_DB` is a DSN or a file. SQL once
   with `?` (`dbkit.Rebind`), `RETURNING id` instead of `LastInsertId`, times as UTC text
   (`dbkit.TimeLayout`, `dbkit.ParseTime`). Migrations only append: a released step is never
   edited or reordered; goweb's come after the app's first ones. Store tests use `testDB` and
   run on both (`GOWEB_TEST_BACKEND=postgres`); CI runs both.
4. **Sign-in is goweb's** (goweb 0003, 0004, 0007; rastreia). Local accounts by default, other
   providers in `auth:`. Every page that shows data needs `Require(auth.Viewer)`; a form that
   changes something `Require(auth.Editor, CSRF(...))` ; targets and profiles
   `auth.Admin` (`TestPagesByLevel`). Never write sign-in
   code here.
5. **Accounts end with their tokens** (goweb 0015; rastreia). `Local.Tokens` is set for
   `/admin/users`, and `valida user` runs `Local.CLI()` built from the same config as the server
   (`TestUserCLI`, with a provider id that isn't `local`). Accounts,
   tokens and ended sessions are files in the data directory or, with `VALIDA_AUTH_DB`, tables only
   the panel's role reaches (goweb 0021, here 0005): the server and the commands both go through
   `signInDB`, the worker refuses the variable. Nothing two replicas would disagree on stays in
   memory (`TestReplicas`).
6. **The API follows goweb's standard** (goweb 0008, 0009,
   [api-standard.md](https://gitlab.gutocarvalho.net/open/base/goweb/-/blob/main/docs/api-standard.md);
   rastreia, registra). `/api/v1` on `api.Router`; reads with `RequireToken`, writes only with
   `RequireScope` and a named scope (a session never writes); objects with `version`, lists with
   `total/limit/offset` (`api.ParsePage`), errors from `api.Error`/`api.Fail`, `GET /health`.
   `openapi.yaml` and the routes change together (`TestAPISpec`); `TestAPI` covers scopes.
7. **People make their own read tokens on `/api-docs`** (goweb 0014; rastreia, vigia). goweb's
   `apidocs` page with `auth.WebTokens`: 1, 7 or 30 days, owned, read only. Write scopes only
   from `valida token add` (`TestAPIDocsPage`).
8. **Background work is in the worker, scheduled in the database** (goweb 0006; rastreia
   `worker.go`). `valida worker`, same image, own container; `jobs.Runner` runs the daily
   cleanup. The scans have a queue of their own, `rounds` (here 0007): each target has its hour, a
   missed one is not made up for, and the work is done elsewhere. Nothing in cron; neither the panel
   nor the worker ever connects to a target (`TestSchedule`, `TestOneAtATime`). Keep each job inside `workerLease`.
9. **Notifications are not here.** When the app needs them, use goweb's `notify` the way
   rastreia does (channels on the web, the worker sends, each app formats its own text).
10. **Security headers on every response**, errors, assets, sign-in and the API included: strict
    CSP without `unsafe-inline`, `nosniff`, `Referrer-Policy`, frame denial
    (`TestSecurityHeadersEverywhere`); no inline script, style or handler in any page
    (`TestPagesHaveNothingInline`). Loosen one directive only, with the reason beside it.
11. **No internal detail on a page or in an API answer.** Errors are logged; the visitor gets the
    translated status (`renderError`), the API `internal` (`apiFail`). Panics cost one request a
    500 (`TestPanicIsContained`).
12. **Reporting to vigia stays in `report.go`** (goweb 0013; registra `report.go` since 0.11.3,
    `TestBuildsWithoutReport` proves the app builds with it deleted). Off without
    `vigia_central`; the token variable must start with `VIGIA_CENTRAL_`; `panel: false` makes the
    installation headless (the worker serves `/healthz` on loopback; the panel refuses to start).
    It plugs in from its `init` (the hooks at the top of config.go); nothing else calls it.
    **To remove it** from an app that will never report: delete `report.go` and
    `report_test.go`, the `reportKeys` line in `fileConfig` (config.go) and the commented keys
    in `config.example.yaml`. What an app reports is a kind defined in
    goweb/report first, queued in the same transaction as the change. Here it is each finished scan,
    counts only (0008, `TestReportRounds`).
13. **The healthcheck follows `VALIDA_LISTEN`** in every form (`TestHealthURL`); never hardcode the
    port elsewhere.
14. **Timeouts and limits.** Server read/write/idle timeouts and a header limit; every handler
    inside `WriteTimeout`; every body limited (`limitBody` on forms, `MaxBytesReader` on the
    API); outbound clients with a timeout.
15. **Both languages** for every text (`TestTextsInBothLanguages`); e-mails and messages too.
16. **Container**: static binary, distroless nonroot (65532), read-only root, no capabilities,
    `no-new-privileges`, a memory limit (docker-compose.yml).
17. **The look is [VISUAL.md](VISUAL.md)**, from open/base/ui: `assets/style.css`, `assets/fonts/`
    and `VISUAL.md` are copies made by its `sync.sh` and its `check.sh` must pass; app rules go
    in `assets/valida.css` (named after the app, so `new.sh` renames it). `family` (`bolha` yellow, `gcn` red) sets the accent; `new.sh` picks
    it from the path (`TestFamily`).
18. **Tests run in CI for real**, offline (fake upstreams with httptest), on both databases. A
    test skipped in CI is a gap. A behaviour change comes with its test. CI's `go:race`
    (ci-templates `go-test.yml`) runs them again with `-race` and in random order, and reports
    coverage and a JUnit file: a race or an order dependence is a bug, even in a test. On demand
    (manual jobs, or ci-templates' `scripts/`): `go:mutation` and `go:fuzz`.
19. **Expensive decisions are written down** in `docs/decisions/`, in the same commit as the change.
20. **Names and files follow the app's name** (here 0004). The prefix is `VALIDA_`, the settings
    `valida.yaml` in a `config/` folder mounted read-only at `/config` (`VALIDA_CONFIG=/config/valida.yaml`),
    one env file per process: `panel.env` for the panel, `worker.env` for the worker (never a
    share of the panel's). A new process gets its own `<process>.env.example` and compose
    `env_file`; a new secret goes in the example of the process that reads it. The containers are
    `valida` and `valida-worker`, the docker network `valida`. `new.sh` keeps these names. The state
    folder (`./data/valida`, `/var/lib/valida`) is the panel's alone: the worker mounts none, and one
    that must keep files gets `<app>-worker`, which the panel never mounts.
21. **On Kubernetes the probes are three** (goweb 0020; `deploy/k8s.yaml`, aprova). Startup and
    liveness on `/livez`, readiness on `/readyz`, never liveness on `/readyz`: a database that is
    down would restart every pod. What a replica cannot work without is a `probes.Check`; anything
    else (a late worker, someone else's API) is `/api/v1/health` only (`TestProbes`).

22. **Nothing reaches a target but through `internal/scan`** (here 0006). The relay goes to the one
    address the target resolved to and answers DNS for that name alone, redirects stay on the host; no loopback, link-local or
    multicast, private only for an internal address. What is in `wire.AlwaysExcluded` never becomes
    a setting. nuclei's command line is built from checked fields only (`TestArgs`); never add a
    free-text option.
23. **A round that did not go well says nothing** (here 0006). A new way for a scan to end badly is a
    new reason in `internal/wire`, with its text in both languages; only a valid round closes a
    finding, and only for the templates in `covered` (`TestFindings`, `TestRounds`).
24. **The scanner has one token and nothing else.** No database, no other secret, no free text in
    its results; the panel checks every field again (`checkResult`, `TestScannerRefusesADatabase`).

## Releasing

- `VERSION` holds `X.Y.Z`; CI adds the build number (`X.Y.Z-BUILD`, in the footer and in
  `/release-notes.json`). A fix is a patch, a feature or option a minor, a breaking change a
  major; docs, tests or CI alone need no bump.
- Every version needs its `CHANGELOG.md` entry (`TestChangelogHasVersion`). It is also the public
  `/release-notes` page: write it for the people who use the app. Unreleased work can sit under
  `## Unreleased`.
- Images go to `registry.gutocarvalho.net/images/<app>` (never the project's own registry). The shared `go:image`
  job (ci-templates `go-image.yml`) builds them for amd64 and arm64, with the base images pinned by
  digest (Renovate updates them). Pin
  the immutable `X.Y.Z-BUILD` tag in deployments.
- Upgrading goweb: read its CHANGELOG, `go get ...@vX.Y.Z`, run both test rounds.
- Code, comments, commits and the README in English; the pages in pt and en. Small commits whose
  message says why.

## Security checks

CI runs `go vet`, the `gofmt` check, the tests on both databases and govulncheck, and the shared
security stage from open/base/ci-templates: betterleaks, govulncheck and trivy block; gosec,
semgrep, hadolint, yamllint, shellcheck and poutine inform. Locally, `~/storage/bin/sec-check .`
runs the same gates. Fix findings at the root; for a false positive use a narrow
`#nosec G### -- reason`, never a broader exception. Before a release that touches sign-in,
permissions, outbound requests or user content, also review it by hand (`bolha-sec` modes 1+2):
scanners don't see authorization.
