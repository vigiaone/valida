# Changelog

All notable changes to valida. Versions follow [SemVer](https://semver.org/); images are
published as `registry.gutocarvalho.net/images/valida:<version>-<build>` and
`registry.gutocarvalho.net/images/valida-scanner:<version>-<build>`.

## 0.4.1 — 2026-12-31

### Changed
- "Report a problem" is quieter: a line of text with two links above the footer, no longer a box, and a plain button at
  the top. ui 0.9.0.

## 0.4.0 — 2026-12-30

### Added
- "Report a problem" in the header, and a block above the footer to report a problem or ask for a feature on
  [Relata](https://relata.gutocarvalho.net), where an e-mail address is enough. The sign-in page has them too.
  They are links with the app's name and version, and nothing is sent until a click. `feedback.show: false` takes them
  off and `feedback.url` names another Relata.

### Changed
- The line of sections looks as in the central panel and stays in sight while the page scrolls. "Report a problem" is at its end.
- goweb 0.56.0 and the family's ui 0.8.0.

## 0.3.2 — 2026-12-27

### Changed
- The small label above the titles reads "vigia · valida", as in every module of the family; it named the
  site that runs valida for its authors. The texts speak of your apps, not of ours.

## 0.3.1 — 2026-12-27

### Changed
- The running version sits under the name at the top, aligned to its right end (open/base/ui 0.6.2).

## 0.3.0 — 2026-12-27

### Added
- The running version beside the name at the top of every page, and in the footer where valida runs
  (Kubernetes, Docker, Podman or directly on the machine).
- Administrators see a notice at the top when a new version is out. The panel looks it up once a day
  in the public repository and registry, and sends nothing about the installation;
  `updates.check: false` turns it off (goweb 0.41, its decision 0022).

## 0.2.0 — 2026-12-27

### Added
- With `vigia_central`, each report says where valida runs (Kubernetes, Docker, Podman or directly on
  the machine), which it finds out by itself (goweb 0.40).

### Changed
- The README says it: valida is made and tested for containers, and running the binary directly on a
  machine is not recommended.

## 0.1.1 — 2026-12-25

### Added
- The dashboard and the front page says what the module uses to do its work, with links: nuclei
  and its templates.

## 0.1.0 — 2026-12-23

First version.

- Targets: each app with its address, weekdays, hour and profile; an internal address to go straight
  to the service.
- Scans with nuclei, one at a time, only inside the hours set in the config file; a missed one is
  written down and not run late. Scan now, test a connection, stop, pause.
- Gentle by design: requests per second and tests at the same time per profile, ceilings in the
  config file, and a brake that stops the scan when the app gets slow or stops answering.
- Each scan says whether it counts, and why not.
- Findings open, close, come back, or are accepted until a date. No request or answer is stored.
- Optional reporting to vigia: that each scan ran and how many findings are open, nothing else.
- An API for all of it.
