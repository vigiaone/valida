# 0002. YAML first: one file holds every setting; the environment only secrets and places

- Status: Accepted; the environment part superseded by [0003](0003-env-only-secrets.md)
- Date: 2026-12-20

## Context

Our apps were configured by environment variables (one `<APP>_*` per setting), then some moved
to a YAML file: monitora and rastreia read everything from it, registra reads it *over* its
variables as a migration path. goweb's confkit (its decision 0011) gives the file strict
decoding, `*_env` names for secrets, reloading and a last good copy in the database; goweb's
auth reads several sign-in providers from an `auth:` section (its 0007). A new app should not
start with two places for the same setting.

## Decision

- One file, `<app>.yaml` (`<APP>_CONFIG`), holds every setting: address, language, look, zone,
  proxies, the app's own keys, the sign-in providers (`auth:`) and the optional parts
  (`vigia_central`, `panel`). Unknown keys are errors. No file: the defaults (the panel then
  refuses to start without `base_url`).
- The environment holds only what the file can't: `<APP>_LISTEN`, `<APP>_DATA_DIR`, `<APP>_DB`,
  `<APP>_CONFIG` and the secrets (`<APP>_SECRET`, `<APP>_AUTH_KEY`, and the variables the file
  names in `*_env`). goweb reads the rest of its `<APP>_*` variables as settings; the app hides
  them (`authEnv`), so a stray variable never overrides the file.
- The sign-in is built from the accepted body (written to a private temporary file for
  `auth.FromEnv`), so a restart on a broken file starts on the last good copy, sign-in included.
  Without an `auth:` section, local accounts.
- Read again every minute (panel) or every tick (worker). Live settings change at once; the rest
  waits for a restart and the log says which.

## Consequences

- The file can live in the infra repository: it never holds a secret.
- `<APP>_BASE_URL` and `<APP>_TRUSTED_PROXIES`, variables in goweb's README, are file keys here
  (`base_url`, `trusted_proxies`).
- Moving an existing app means writing its variables into the file once; registra's "file over
  variables" stays a migration path for old apps, not the standard.
