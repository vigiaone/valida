# 0005. With several replicas, the panel's state is in a database with a role of its own

- Status: Accepted
- Date: 2026-12-22

## Context

0004 keeps the panel's accounts, API tokens and ended sessions in `/var/lib/<app>`, a folder the
worker never mounts, so a worker that is taken over cannot make itself an administrator. Files in
a folder also mean one replica. goweb 0.35.0 (its decision 0021) can keep the same things, and the
failed sign-ins, in a database.

## Decision

- **`<APP>_AUTH_DB`** (bootstrap, optional) is where they go: a `postgres://` DSN or a SQLite file.
  Empty: the files, as in 0004, and one replica.
- **Its own role.** On PostgreSQL the tables are in the app's database, in the schema `auth` owned
  by the role `<app>_auth`. The app's role, which the worker uses, cannot read or write them: what
  the separate folder did, a separate role does. The DSN is the panel's alone: on a server
  `/etc/<app>/auth-db.env`, in Kubernetes a Secret only the panel's pod names.
- **The worker refuses to start** with `<APP>_AUTH_DB` in its environment.
- **The server and the `user` and `token` commands** open it the same way (`signInDB`).
- With it, `/data` is empty: the panel mounts none in Kubernetes, and runs two replicas with
  `RollingUpdate`.
- Moving: start once with the old `/data` still mounted and `<APP>_AUTH_DB` set. The files are
  read once and left as they are.

## Consequences

- This replaces 0004's state folder for the apps that set it; the rest of 0004 stays.
- Two DSNs and two roles per app instead of one.
- During a rolling update the old and the new version use the same tables: a migration must leave
  the old version working (add; remove only in a later release).
