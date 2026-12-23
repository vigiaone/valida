# 0006. Scan without hurting, and say when a scan means nothing

- Status: Accepted
- Date: 2026-12-23

## Context

nuclei was run by hand and by cron. Two things went wrong with that: a scan could push a small app
until it stopped answering, and a scan that nuclei had given up on halfway exited 0 with no
findings, which reads exactly like a clean app. A target field that takes any address would also
turn the panel into a way to probe the inside of the network.

## Decision

- **The scanner connects to one address.** nuclei gets a DNS server that knows the target's name
  only and points it at a relay on the scanner's loopback, which passes the bytes to the address the
  target resolved to at the start. The app sees its real name; a template that asks for another
  name finds none. nuclei follows redirects on the same host only (`-fhr`), because one to an IP
  number would not ask the DNS server. What is left (a template with an address written in it) is
  for the network: the scanner's NetworkPolicy in `deploy/k8s.yaml`.
- **TLS ends at the relay**, also for a public address, whose certificate the relay checks. Without
  that the answers could not be counted, and an app behind a firewall that turns the scanner away
  would look clean.
- **The file decides what and how hard.** `targets.domains` and `targets.internal` say what may be a
  target, `scan.*` the hours and the ceilings. A page cannot go past them, and they are checked again
  when a round starts. IP numbers are never accepted.
- **Kinds of template that may hurt are excluded in the code** (`wire.AlwaysExcluded`), not in a
  setting.
- **A brake outside nuclei.** The scanner measures the app before the scan and every 5 seconds
  during it; several slow or failed answers in a row cut the relay and kill nuclei.
- **Each round is valid or not, with a reason.** It is not when the brake stopped it, time ran out,
  nuclei sent too little, too many requests failed, or the app turned most of them away (from a public address, a 403 counts too). Only a valid
  round closes a finding, and only one whose template it ran.
- **No request or answer is stored**, only template, severity, matcher and path without the query.

## Consequences

Scans are slow: at 5 requests per second one takes about 50 minutes, and one runs at a time, so the
night has room for about six. Templates that call back to an outside server, use a browser or talk
something else than HTTP do not run. A finding in a template that left the release stays open until
somebody accepts it.
