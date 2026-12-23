# 0007. The scanner apart, one round at a time

- Status: Accepted
- Date: 2026-12-23

## Context

The scanner talks to whatever the targets answer and runs a large third-party program. The family's
worker has the database. The family's scheduler (goweb `jobs`) has one schedule per app and runs a
missed slot as soon as the worker is back, and a job cut short again when its lease ends: for a scan,
both mean the middle of the day.

## Decision

- **Three processes.** The panel, the worker (plans, never connects to a target) and the scanner, in
  an image of its own with nuclei and its templates. The scanner has a token with the scope
  `scan:run` and no database: it asks the panel for a round, says every 15 seconds that it goes on,
  and hands in one result.
- **A table of rounds is the queue.** A slot is a unique key, so it is queued once. The running scan
  holds a unique column, so the database refuses a second one whatever the replicas do.
- **A round is never repeated by itself.** A slot more than `scan.late_minutes` late, or that would
  not fit before the window closes, is missed. A scanner silent for 3 minutes loses its round; its
  late result is refused.
- **"Test the connection" is a round too**, in a loop of its own, so that it goes the way a scan goes
  and does not wait for one to end.

## Consequences

A scan lost to a restart waits for next week, or for somebody to press the button. More scanners
would not scan faster; to do that, the unique column is what would change.

nuclei runs as the same user as the scanner, with an environment of its own but in reach of the
scanner's. If a target's answer ever took nuclei over, what it would get is the token: it can take
rounds and hand in results, not read the panel, change a target or reach a database.
