package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/dbkit"
	"gitlab.gutocarvalho.net/open/vigia/valida/internal/wire"
)

// A round is one visit to one target. The worker queues the scheduled ones, a person the others;
// the scanner claims them one at a time. The column "running" is UNIQUE and holds 1 in the one
// scan that runs: the database itself refuses a second, whatever the replicas do. A round is
// never run again by itself: when the scanner is lost, the round ends as lost.

const (
	statusQueued  = "queued"
	statusRunning = "running"
	statusDone    = "done"

	bySchedule = "schedule"

	claimLease   = 3 * time.Minute  // without news for this long, the scanner is lost
	minRoom      = 10 * time.Minute // a scan does not start with less than this left in the window
	manualWaits  = 2 * time.Hour    // how long a round asked for by hand may wait for its turn
	checkLimit   = 2 * time.Minute
	checkWaits   = 5 * time.Minute
	missedWithin = 24 * time.Hour // how far back a slot nobody ran is written down as missed
)

type round struct {
	ID        int64
	TargetID  int64
	Target    string
	Kind      string
	Status    string
	Valid     bool
	Reason    string
	CreatedBy string
	CreatedAt time.Time
	NotAfter  time.Time
	Started   time.Time
	Deadline  time.Time
	Finished  time.Time
	CancelBy  string
	Profile   string
	Settings  wire.Profile // as it ran
	Seconds   int
	Templates int64
	Requests  int64
	Planned   int64
	Errors    int64
	Baseline  int
	Latency   int
	Peak      int
	Nuclei    string
	Release   string
	Found     int
	New       int
	Gone      int
}

func (r round) Scheduled() bool { return r.CreatedBy == bySchedule }

// Percent is how far a running scan is.
func (r round) Percent() int {
	if r.Planned <= 0 {
		return 0
	}
	return int(min(100, r.Requests*100/r.Planned))
}

const roundCols = `id, target_id, target, kind, status, valid, reason, created_by, created_at, not_after, started_at, deadline, finished_at, cancel_by, profile, settings,
	seconds, templates, requests, planned, errors, baseline_ms, latency_ms, peak_ms, nuclei_version, templates_version, found, fresh, gone`

func readRound(row scanRow) (round, error) {
	var (
		r                                              round
		created, notAfter, started, deadline, finished sql.NullString
		settings                                       string
	)
	if err := row.Scan(&r.ID, &r.TargetID, &r.Target, &r.Kind, &r.Status, &r.Valid, &r.Reason, &r.CreatedBy, &created, &notAfter, &started, &deadline, &finished, &r.CancelBy,
		&r.Profile, &settings, &r.Seconds, &r.Templates, &r.Requests, &r.Planned, &r.Errors, &r.Baseline, &r.Latency, &r.Peak, &r.Nuclei, &r.Release, &r.Found, &r.New, &r.Gone); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = errNotFound
		}
		return r, err
	}
	r.CreatedAt, r.NotAfter, r.Started = dbkit.ParseTime(created), dbkit.ParseTime(notAfter), dbkit.ParseTime(started)
	r.Deadline, r.Finished = dbkit.ParseTime(deadline), dbkit.ParseTime(finished)
	_ = json.Unmarshal([]byte(settings), &r.Settings) // empty until it runs
	return r, nil
}

func (s *store) round(ctx context.Context, id int64) (round, error) {
	return readRound(s.db.QueryRowContext(ctx, s.q(`SELECT `+roundCols+` FROM rounds WHERE id = ?`), id))
}

// rounds is a page of scans, newest first; targetID 0 is every target.
func (s *store) rounds(ctx context.Context, targetID int64, limit, offset int) ([]round, int, error) {
	where, args := `kind = ?`, []any{wire.KindScan}
	if targetID != 0 {
		where, args = where+` AND target_id = ?`, append(args, targetID)
	}
	var total int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM rounds WHERE `+where), args...).Scan(&total); err != nil { // #nosec G202 -- fixed text, values are parameters
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+roundCols+` FROM rounds WHERE `+where+` ORDER BY id DESC LIMIT ? OFFSET ?`), append(args, limit, offset)...) // #nosec G202 -- as above
	out, err := each(rows, err, readRound)
	return out, total, err
}

// lastCheck is a target's newest connection test, finished or not.
func (s *store) lastCheck(ctx context.Context, targetID int64) (round, error) {
	return readRound(s.db.QueryRowContext(ctx, s.q(`SELECT `+roundCols+` FROM rounds WHERE target_id = ? AND kind = ? ORDER BY id DESC LIMIT 1`), targetID, wire.KindCheck))
}

// waiting is what runs or is about to, in order.
func (s *store) waiting(ctx context.Context) ([]round, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+roundCols+` FROM rounds WHERE kind = ? AND status IN (?, ?) ORDER BY CASE status WHEN 'running' THEN 0 ELSE 1 END, id`),
		wire.KindScan, statusRunning, statusQueued)
	return each(rows, err, readRound)
}

// latest is each target's last finished round of a kind; validOnly skips those that say nothing.
func (s *store) latest(ctx context.Context, kind string, validOnly bool) (map[int64]round, error) {
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+roundCols+` FROM rounds WHERE id IN
		(SELECT MAX(id) FROM rounds WHERE kind = ? AND status = ? AND valid >= ? GROUP BY target_id)`), kind, statusDone, onOff(validOnly))
	rs, err := each(rows, err, readRound)
	out := map[int64]round{}
	for _, r := range rs {
		out[r.TargetID] = r
	}
	return out, err
}

// plan queues the slots that are due, and writes down as missed those nobody was there to queue.
// The slot is UNIQUE: two workers, or the same one twice, queue it once.
func (s *store) plan(ctx context.Context, l live, now time.Time) (queued int, err error) {
	ts, err := s.targets(ctx)
	if err != nil {
		return 0, err
	}
	for _, t := range ts {
		slot, ok := t.slot(now, l.loc, -1)
		if !t.Enabled || !ok || slot.Before(t.Since) || now.Sub(slot) > missedWithin {
			continue
		}
		status, reason, finished := statusQueued, "", any(nil)
		if now.Sub(slot) > l.catchUp || !l.window.open(slot) { // too late, or the file closed that hour
			status, reason, finished = statusDone, wire.ReasonLate, dbTime(now)
		}
		res, err := s.db.ExecContext(ctx, s.q(`INSERT INTO rounds (target_id, target, kind, slot, status, reason, created_by, created_at, not_after, finished_at, profile)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (slot) DO NOTHING`), t.ID, t.Name, wire.KindScan, fmt.Sprintf("%d@%s", t.ID, slot.UTC().Format(time.RFC3339)),
			status, reason, bySchedule, dbTime(now), dbTime(l.window.end(slot)), finished, t.Profile)
		if err != nil {
			return queued, err
		}
		if n, err := res.RowsAffected(); err == nil && n > 0 && status == statusQueued {
			queued++
		}
	}
	return queued, nil
}

// ask queues a round by hand; one per target and kind waits or runs at a time.
func (s *store) ask(ctx context.Context, t target, kind, by string, now time.Time) (int64, error) {
	waits := manualWaits
	if kind == wire.KindCheck {
		waits = checkWaits
	}
	var id int64
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM rounds WHERE target_id = ? AND kind = ? AND status IN (?, ?)`), t.ID, kind, statusQueued, statusRunning).Scan(&n); err != nil {
			return err
		} else if n > 0 {
			return errBusy
		}
		return tx.QueryRowContext(ctx, s.q(`INSERT INTO rounds (target_id, target, kind, status, created_by, created_at, not_after, profile) VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`),
			t.ID, t.Name, kind, statusQueued, by, dbTime(now), dbTime(now.Add(waits)), t.Profile).Scan(&id)
	})
	return id, err
}

// stop ends a waiting round, or tells the scanner to end the running one.
func (s *store) stop(ctx context.Context, id int64, by string, now time.Time) error {
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE rounds SET cancel_by = ?, status = CASE status WHEN 'queued' THEN 'done' ELSE status END,
		reason = CASE status WHEN 'queued' THEN ? ELSE reason END, finished_at = CASE status WHEN 'queued' THEN `+s.timeParam()+` ELSE finished_at END
		WHERE id = ? AND status IN (?, ?)`), by, wire.ReasonCanceled, dbTime(now), id, statusQueued, statusRunning) // #nosec G202 -- a fixed cast
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return errNotFound
	}
	return nil
}

// timeParam is a placeholder PostgreSQL knows to be a time where nothing else says so.
func (s *store) timeParam() string {
	if dbkit.Rebind(s.db, "?") == "?" {
		return "?"
	}
	return "CAST(? AS TIMESTAMPTZ)"
}

// sweep ends what can no longer happen: a scanner that went silent, a round that waited too long.
func (s *store) sweep(ctx context.Context, now time.Time) error {
	if _, err := s.db.ExecContext(ctx, s.q(`UPDATE rounds SET status = ?, running = NULL, valid = 0, reason = ?, finished_at = ? WHERE status = ? AND heartbeat_at < ?`),
		statusDone, wire.ReasonLost, dbTime(now), statusRunning, dbTime(now.Add(-claimLease))); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, s.q(`UPDATE rounds SET status = ?, reason = ?, finished_at = ? WHERE status = ? AND (not_after < ? OR (created_by = ? AND not_after < ?))`),
		statusDone, wire.ReasonLate, dbTime(now), statusQueued, dbTime(now), bySchedule, dbTime(now.Add(minRoom)))
	return err
}

// claim hands the next round of a kind to the scanner: nil when there is none, or a scan runs.
func (s *store) claim(ctx context.Context, kind string, l live, now time.Time) (*wire.Job, error) {
	if err := s.sweep(ctx, now); err != nil {
		return nil, err
	}
	for {
		r, err := readRound(s.db.QueryRowContext(ctx, s.q(`SELECT `+roundCols+` FROM rounds WHERE kind = ? AND status = ? ORDER BY id LIMIT 1`), kind, statusQueued))
		if errors.Is(err, errNotFound) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
		j, reason, err := s.prepare(ctx, r, l, now)
		if err != nil {
			return nil, err
		}
		if reason != "" { // the file or the target changed since it was queued
			if _, err := s.db.ExecContext(ctx, s.q(`UPDATE rounds SET status = ?, reason = ?, finished_at = ? WHERE id = ? AND status = ?`),
				statusDone, reason, dbTime(now), r.ID, statusQueued); err != nil {
				return nil, err
			}
			continue
		}
		settings, err := json.Marshal(j.Profile)
		if err != nil {
			return nil, err
		}
		running := any(nil)
		if kind == wire.KindScan {
			running = 1
		}
		res, err := s.db.ExecContext(ctx, s.q(`UPDATE rounds SET status = ?, running = ?, claim = ?, settings = ?, started_at = ?, heartbeat_at = ?, deadline = ?
			WHERE id = ? AND status = ? AND NOT EXISTS (SELECT 1 FROM rounds o WHERE o.running = 1 AND ? = 'scan')`),
			statusRunning, running, j.Claim, string(settings), dbTime(now), dbTime(now), dbTime(j.Deadline), r.ID, statusQueued, kind)
		if err != nil {
			var n int // two at the same instant: the UNIQUE column let one through
			if e := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM rounds WHERE running = 1`).Scan(&n); e == nil && n > 0 {
				return nil, nil
			}
			return nil, err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return nil, err
		}
		return j, nil
	}
}

// prepare builds the job from the target, the profile and the file as they are now.
func (s *store) prepare(ctx context.Context, r round, l live, now time.Time) (*wire.Job, string, error) {
	t, err := s.target(ctx, r.TargetID)
	if errors.Is(err, errNotFound) {
		return nil, wire.ReasonCanceled, nil
	} else if err != nil {
		return nil, "", err
	}
	if t, e := checkTarget(t, l); e["url"] != "" || e["address"] != "" {
		return nil, wire.ReasonAddress, nil
	} else if r.Kind == wire.KindCheck {
		return &wire.Job{ID: r.ID, Claim: rand.Text(), Kind: r.Kind, Target: wire.Target{Name: t.Name, URL: t.URL, Address: t.Address}, Brake: l.brake, Deadline: now.Add(checkLimit)}, "", nil
	}
	p, err := s.profile(ctx, s.db, t.Profile)
	if errors.Is(err, errNotFound) {
		return nil, wire.ReasonScanner, nil
	} else if err != nil {
		return nil, "", err
	}
	held := l.hold(p.Profile)
	deadline := now.Add(time.Duration(held.MaxMinutes) * time.Minute)
	if r.Scheduled() && r.NotAfter.Before(deadline) {
		deadline = r.NotAfter
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT DISTINCT template FROM findings WHERE target_id = ? AND status = ? ORDER BY template`), t.ID, findingOpen)
	open, err := each(rows, err, func(r scanRow) (v string, err error) { err = r.Scan(&v); return })
	if err != nil {
		return nil, "", err
	}
	return &wire.Job{ID: r.ID, Claim: rand.Text(), Kind: r.Kind, Target: wire.Target{Name: t.Name, URL: t.URL, Address: t.Address}, Profile: held, Brake: l.brake,
		Deadline: deadline, OpenTemplates: open}, "", nil
}

// errClaim: the round is not this scanner's any more.
var errClaim = errors.New("the round is no longer yours")

// progress keeps a claim alive; cancel says that somebody pressed stop.
func (s *store) progress(ctx context.Context, id int64, p wire.Progress, now time.Time) (cancel bool, err error) {
	var by string
	err = s.db.QueryRowContext(ctx, s.q(`UPDATE rounds SET heartbeat_at = ?, requests = ?, planned = ?, latency_ms = ? WHERE id = ? AND claim = ? AND status = ? RETURNING cancel_by`),
		dbTime(now), max(0, p.Requests), max(0, p.Planned), max(0, p.Latency), id, p.Claim, statusRunning).Scan(&by)
	if errors.Is(err, sql.ErrNoRows) {
		return false, errClaim
	}
	return by != "", err
}

// finish takes the one result of a claimed round and updates the findings with it. What was found
// is kept even from a round that is not valid; only a valid one can say that something is gone.
func (s *store) finish(ctx context.Context, id int64, w wire.Result, now time.Time) (round, error) {
	var r round
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		if w.Valid {
			w.Reason = ""
		}
		res, err := tx.ExecContext(ctx, s.q(`UPDATE rounds SET status = ?, running = NULL, claim = '', valid = ?, reason = ?, finished_at = ?, seconds = ?, templates = ?, requests = ?,
			planned = ?, errors = ?, baseline_ms = ?, peak_ms = ?, nuclei_version = ?, templates_version = ? WHERE id = ? AND claim = ? AND status = ?`),
			statusDone, onOff(w.Valid), w.Reason, dbTime(now), w.Seconds, w.Templates, w.Requests, w.Planned, w.Errors, w.Baseline, w.Peak, w.NucleiVersion, w.TemplatesVersion,
			id, w.Claim, statusRunning)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return errClaim
		}
		if r, err = readRound(tx.QueryRowContext(ctx, s.q(`SELECT `+roundCols+` FROM rounds WHERE id = ?`), id)); err != nil {
			return err
		}
		if r.Kind == wire.KindScan {
			if r.New, r.Gone, err = s.applyFindings(ctx, tx, r, w, now); err != nil {
				return err
			}
			r.Found = len(w.Findings)
			if _, err := tx.ExecContext(ctx, s.q(`UPDATE rounds SET found = ?, fresh = ?, gone = ? WHERE id = ?`), r.Found, r.New, r.Gone, id); err != nil {
				return err
			}
		}
		return nil
	})
	return r, err
}

// versionText is what the scanner may say of its versions: no free text.
var versionText = regexp.MustCompile(`^[0-9A-Za-z.+-]{0,40}$`)

// checkResult holds a scanner's result to what one may be, before anything is stored.
func checkResult(w wire.Result) error {
	known := []string{wire.ReasonAddress, wire.ReasonDown, wire.ReasonSlow, wire.ReasonFailing, wire.ReasonFew, wire.ReasonEarly, wire.ReasonErrors, wire.ReasonRefused,
		wire.ReasonTime, wire.ReasonCanceled, wire.ReasonScanner}
	switch {
	case w.Claim == "":
		return errors.New("claim")
	case !w.Valid && !slices.Contains(known, w.Reason):
		return errors.New("reason")
	case min(w.Seconds, w.Baseline, w.Peak) < 0 || min(w.Templates, w.Requests, w.Planned, w.Errors) < 0:
		return errors.New("a negative number")
	case !versionText.MatchString(w.NucleiVersion) || !versionText.MatchString(w.TemplatesVersion):
		return errors.New("version")
	case len(w.Findings) > 2000 || len(w.Covered) > 5000:
		return errors.New("too long a list")
	}
	return checkFindings(w.Findings)
}

// prune forgets rounds older than keep, never a target's last ones.
func (s *store) prune(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, s.q(`DELETE FROM rounds WHERE status = ? AND created_at < ? AND id NOT IN (SELECT MAX(id) FROM rounds GROUP BY target_id, kind, valid)`),
		statusDone, dbTime(before))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
