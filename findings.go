package main

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"gitlab.gutocarvalho.net/open/base/goweb/dbkit"
	"gitlab.gutocarvalho.net/open/vigia/valida/internal/scan"
	"gitlab.gutocarvalho.net/open/vigia/valida/internal/wire"
)

// A finding is one template matching at one path of one target. It stays open until a valid round
// that ran that same template no longer sees it: a change of profile, or a template that left the
// weekly release, closes nothing.

const (
	findingOpen = "open"
	findingGone = "gone"
)

var findingStates = []string{findingOpen, "accepted", findingGone, "all"}

type finding struct {
	ID       int64
	TargetID int64
	Target   string
	Template string
	Matcher  string
	Path     string
	Name     string
	Severity string
	Status   string
	First    time.Time
	Last     time.Time
	Opened   int64 // the round that saw it first (or again)
	LastSeen int64 // the last round that saw it
	GoneAt   time.Time
	Until    time.Time // accepted until then
	Reason   string
	By       string
}

// State is what the pages show: open, accepted (somebody took the risk, until a date) or gone.
func (f finding) State(now time.Time) string {
	if f.Status == findingOpen && f.Until.After(now) {
		return "accepted"
	}
	return f.Status
}

func checkFindings(fs []wire.Finding) error {
	for _, f := range fs {
		if !scan.SafeTemplate(f.Template) || !slices.Contains(wire.Severities, f.Severity) || len(f.Name) > 200 || len(f.Matcher) > 128 ||
			len(f.Path) > 300 || !strings.HasPrefix(f.Path, "/") || strings.ContainsAny(f.Path, "?#") ||
			!utf8.ValidString(f.Name+f.Matcher+f.Path) || strings.ContainsFunc(f.Name+f.Matcher+f.Path, func(r rune) bool { return r < ' ' }) {
			return errors.New("a finding")
		}
	}
	return nil
}

const findingCols = `id, target_id, target, template, matcher, path, name, severity, status, first_seen, last_seen, opened_round, last_round, gone_at, accepted_until, accepted_reason, accepted_by`

func readFinding(r scanRow) (finding, error) {
	var (
		f                        finding
		first, last, gone, until sql.NullString
	)
	if err := r.Scan(&f.ID, &f.TargetID, &f.Target, &f.Template, &f.Matcher, &f.Path, &f.Name, &f.Severity, &f.Status, &first, &last, &f.Opened, &f.LastSeen, &gone, &until, &f.Reason, &f.By); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = errNotFound
		}
		return f, err
	}
	f.First, f.Last, f.GoneAt, f.Until = dbkit.ParseTime(first), dbkit.ParseTime(last), dbkit.ParseTime(gone), dbkit.ParseTime(until)
	return f, nil
}

func (s *store) applyFindings(ctx context.Context, tx *sql.Tx, r round, w wire.Result, now time.Time) (fresh, gone int, err error) {
	rows, err := tx.QueryContext(ctx, s.q(`SELECT `+findingCols+` FROM findings WHERE target_id = ?`), r.TargetID)
	known, err := each(rows, err, readFinding)
	if err != nil {
		return 0, 0, err
	}
	type key struct{ template, matcher, path string }
	byKey := map[key]finding{}
	for _, f := range known {
		byKey[key{f.Template, f.Matcher, f.Path}] = f
	}
	seen := map[key]bool{}
	for _, n := range w.Findings {
		k := key{n.Template, n.Matcher, n.Path}
		if seen[k] {
			continue
		}
		seen[k] = true
		f, had := byKey[k]
		switch {
		case !had:
			fresh++
			_, err = tx.ExecContext(ctx, s.q(`INSERT INTO findings (target_id, target, template, matcher, path, name, severity, status, first_seen, last_seen, opened_round, last_round)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`), r.TargetID, r.Target, n.Template, n.Matcher, n.Path, n.Name, n.Severity, findingOpen, dbTime(now), dbTime(now), r.ID, r.ID)
		case f.Status == findingGone:
			fresh++ // it came back: new again, and whoever had accepted it decides again
			_, err = tx.ExecContext(ctx, s.q(`UPDATE findings SET status = ?, name = ?, severity = ?, last_seen = ?, opened_round = ?, last_round = ?, gone_at = NULL,
				accepted_until = NULL, accepted_reason = '', accepted_by = '' WHERE id = ?`), findingOpen, n.Name, n.Severity, dbTime(now), r.ID, r.ID, f.ID)
		default:
			_, err = tx.ExecContext(ctx, s.q(`UPDATE findings SET name = ?, severity = ?, last_seen = ?, last_round = ? WHERE id = ?`), n.Name, n.Severity, dbTime(now), r.ID, f.ID)
		}
		if err != nil {
			return 0, 0, err
		}
	}
	if !w.Valid {
		return fresh, 0, nil
	}
	for _, f := range known {
		if f.Status != findingOpen || seen[key{f.Template, f.Matcher, f.Path}] || !slices.Contains(w.Covered, f.Template) {
			continue
		}
		gone++
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE findings SET status = ?, gone_at = ? WHERE id = ?`), findingGone, dbTime(now), f.ID); err != nil {
			return 0, 0, err
		}
	}
	return fresh, gone, nil
}

// findingFilter is what the page and the API ask for; zero values mean everything.
type findingFilter struct {
	State    string // one of findingStates
	TargetID int64
	Severity string
	Round    int64 // opened by this round
}

const sevOrder = `CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END`

func (s *store) findings(ctx context.Context, ff findingFilter, now time.Time, limit, offset int) ([]finding, int, error) {
	where, args := []string{"1 = 1"}, []any{}
	add := func(c string, a ...any) { where, args = append(where, c), append(args, a...) }
	switch ff.State {
	case findingOpen:
		add(`status = 'open' AND (accepted_until IS NULL OR accepted_until <= ?)`, dbTime(now))
	case "accepted":
		add(`status = 'open' AND accepted_until > ?`, dbTime(now))
	case findingGone:
		add(`status = 'gone'`)
	}
	if ff.TargetID != 0 {
		add(`target_id = ?`, ff.TargetID)
	}
	if ff.Severity != "" {
		add(`severity = ?`, ff.Severity)
	}
	if ff.Round != 0 {
		add(`opened_round = ?`, ff.Round)
	}
	cond := strings.Join(where, " AND ")
	var total int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM findings WHERE `+cond), args...).Scan(&total); err != nil { // #nosec G202 -- fixed conditions, values are parameters
		return nil, 0, err
	}
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT `+findingCols+` FROM findings WHERE `+cond+` ORDER BY `+sevOrder+`, target, template, path LIMIT ? OFFSET ?`), append(args, limit, offset)...) // #nosec G202 -- as above
	out, err := each(rows, err, readFinding)
	return out, total, err
}

func (s *store) finding(ctx context.Context, id int64) (finding, error) {
	return readFinding(s.db.QueryRowContext(ctx, s.q(`SELECT `+findingCols+` FROM findings WHERE id = ?`), id))
}

// counts is how many findings are open, by severity.
type counts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

func (c counts) Total() int { return c.Critical + c.High + c.Medium + c.Low }

func (c *counts) add(sev string, n int) {
	switch sev {
	case "critical":
		c.Critical += n
	case "high":
		c.High += n
	case "medium":
		c.Medium += n
	case "low":
		c.Low += n
	}
}

// openCounts is each target's open findings, the accepted ones left out.
func (s *store) openCounts(ctx context.Context, q querier, now time.Time) (map[int64]counts, error) {
	rows, err := q.QueryContext(ctx, s.q(`SELECT target_id, severity, COUNT(*) FROM findings WHERE status = 'open' AND (accepted_until IS NULL OR accepted_until <= ?) GROUP BY target_id, severity`), dbTime(now))
	type row struct {
		id  int64
		sev string
		n   int
	}
	rs, err := each(rows, err, func(r scanRow) (v row, err error) { err = r.Scan(&v.id, &v.sev, &v.n); return })
	out := map[int64]counts{}
	for _, r := range rs {
		c := out[r.id]
		c.add(r.sev, r.n)
		out[r.id] = c
	}
	return out, err
}

const maxAccept = 365 // days a risk may be accepted for

// accept takes the risk of an open finding until a date; days 0 takes the acceptance back.
func (s *store) accept(ctx context.Context, id int64, reason, by string, days int, now time.Time) error {
	until := any(nil)
	if days > 0 {
		until = dbTime(now.AddDate(0, 0, days))
	} else {
		reason, by = "", ""
	}
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE findings SET accepted_until = ?, accepted_reason = ?, accepted_by = ? WHERE id = ? AND status = ?`), until, reason, by, id, findingOpen)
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
