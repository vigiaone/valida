# 0003. File only: the environment holds secrets and bootstrap, a setting variable refuses start

- Status: Accepted
- Date: 2026-12-21
- Supersedes: the environment part of [0002](0002-yaml-first-config.md)

## Context

0002 put every setting in `<app>.yaml` but left two soft edges. goweb's own setting variables
(`<APP>_BASE_URL`, `<APP>_TOTP_LEVEL`...) were hidden silently, so a stale one in a deployment
did nothing and nobody noticed. And apps moving from variables (registra, ajuda, centraliza)
read the file *over* the variables during 0.x/1.x, with the environment filling what the file
left out: two places for the same setting, the thing 0002 wanted to avoid. A `*_env` key could
also name any variable, including the database DSN or another key's secret, which would then go
wherever that key's secret goes.

## Decision

- **File only.** Every setting comes from the file. There is no environment fallback, in any
  version.
- **The environment holds only secrets and bootstrap**: `<APP>_LISTEN`, `<APP>_DATA_DIR`,
  `<APP>_DB` and `<APP>_CONFIG` (what the process needs before it can read the file), the fixed
  secrets (`<APP>_SECRET`, `<APP>_AUTH_KEY`), and the variables the file names in `*_env` keys.
- **A former setting variable refuses start.** Each variable that held a setting (the app's own
  from earlier versions, and the ones goweb's `auth.FromEnv` reads) is listed with its file key
  (`retiredEnv`); one set in the environment stops the panel, the worker and the CLI with a
  message naming the variable and the key, never the value.
- **A `*_env` key names a variable of its own.** It may rename where a secret lives, but it is
  refused when it names one of the app's fixed variables (bootstrap, secrets, former settings)
  or a variable another key already names. The error names the keys, never a value.

## Consequences

- A forgotten variable is loud on the next deploy instead of silently ignored; the fix is
  always the same: move it to the key the message names and delete the variable.
- Moving an existing app off variables is one breaking release: write the variables into the
  file, drop the fallback, list the old names so they refuse start. "File over variables" is no
  longer a migration path.
- A new setting never gets a variable. A new secret gets a `*_env` key in the file.
