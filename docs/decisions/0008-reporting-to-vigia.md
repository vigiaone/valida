# 0008. What valida reports to vigia: that a scan ran, never what it found

- Status: Accepted
- Date: 2026-12-23

## Context

valida can report to vigia, the family's central platform (`report.go`, goweb decision 0013). What
it knows is what a stranger could exploit, and at which address. The platform shows an
organization's data to everyone in it, has its own sign-in and keeps what it receives.

## Decision

- **One item per finished scan, kind `round`** (goweb's `report.ValidaRound`), keyed by the target's
  name and the round's number, so the platform has the executions and not only the last one. A
  missed scan and one whose scanner disappeared are sent too; connection tests are not.
- **Counts only**: the target's name in valida, when it ended, schedule or by hand, whether it
  counts and why not, how long, how many requests, findings that appeared, were resolved and are
  open (by severity), and when the next one is.
- **Never** an address, a template, a path, a person's name or an error's text
  (`TestReportRounds`).
- **The worker queues them**, not the panel that takes the result: a round can end without a
  scanner. The item and the mark on the round go in one transaction, so each goes once.
- Turned on later, it sends the last 8 days, with the counts open today.

## Consequences

- The platform shows that the scans happen and which app needs a look; the look itself goes through
  valida's own permissions.
- Choose target names that may be seen by everybody in the organization.
- Sending more needs a new kind in goweb, a new check in the platform and a new decision here.
