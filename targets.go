package main

import (
	"context"
	"database/sql"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/dbkit"
	"gitlab.gutocarvalho.net/open/vigia/valida/internal/scan"
	"gitlab.gutocarvalho.net/open/vigia/valida/internal/wire"
)

// target is an app to scan, and when.
type target struct {
	ID      int64
	Name    string
	URL     string
	Address string // the service inside, host:port or tls:host:port; empty = the URL as the world sees it
	Enabled bool
	Days    []time.Weekday // empty: only by hand
	At      string         // "02:30", in the file's timezone
	Profile string

	Since     time.Time // slots before this do not count: the schedule was another
	UpdatedBy string
	UpdatedAt time.Time
}

// fieldErrors are what is wrong with a form or a body: field → code (the page's text keys err_*,
// the API's codes).
type fieldErrors map[string]string

func (e fieldErrors) add(field, code string) {
	if e[field] == "" {
		e[field] = code
	}
}

var (
	safeName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,38}[a-z0-9])?$`)
	hostName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$`)
)

// under says whether host is one of the domains or inside one.
func under(host string, domains []string) bool {
	return slices.ContainsFunc(domains, func(d string) bool { return host == d || strings.HasSuffix(host, "."+d) })
}

// checkTarget cleans a target and holds it to the file: only our own domains, only services where
// ours are, only hours inside the window. It runs again when a round is about to start, because
// the file may have changed since.
func checkTarget(t target, l live) (target, fieldErrors) {
	e := fieldErrors{}
	t.Name = strings.ToLower(strings.TrimSpace(t.Name))
	if !safeName.MatchString(t.Name) {
		e.add("name", "name")
	}
	u, err := url.Parse(strings.TrimSpace(t.URL))
	switch {
	case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "":
		e.add("url", "url")
	case !hostName.MatchString(strings.ToLower(u.Hostname())) || !portOK(u.Port(), true):
		e.add("url", "url")
	case !under(strings.ToLower(u.Hostname()), l.domains):
		e.add("url", "domain")
	default:
		t.URL = u.Scheme + "://" + strings.ToLower(u.Host)
	}
	if t.Address = strings.ToLower(strings.TrimSpace(t.Address)); t.Address != "" {
		host, port, err := net.SplitHostPort(strings.TrimPrefix(t.Address, "tls:"))
		_, ipErr := netip.ParseAddr(host)
		switch {
		case err != nil || !portOK(port, false) || ipErr == nil || !hostName.MatchString(host):
			e.add("address", "address")
		case !under(host, l.internal):
			e.add("address", "internal")
		}
	}
	if len(t.Days) > 0 || t.At != "" {
		if min, err := clock(t.At); err != nil {
			e.add("at", "at")
		} else if !l.window.contains(min) {
			e.add("at", "window")
		}
	}
	if t.Profile == "" {
		e.add("profile", "profile")
	}
	return t, e
}

func portOK(p string, empty bool) bool {
	if p == "" {
		return empty
	}
	n, err := strconv.Atoi(p)
	return err == nil && n > 0 && n < 65536
}

const targetCols = `id, name, url, address, enabled, days, start_at, profile, schedule_since, updated_by, updated_at`

func readTarget(r scanRow) (target, error) {
	var (
		t         target
		days      string
		since, up sql.NullString
	)
	if err := r.Scan(&t.ID, &t.Name, &t.URL, &t.Address, &t.Enabled, &days, &t.At, &t.Profile, &since, &t.UpdatedBy, &up); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = errNotFound
		}
		return t, err
	}
	t.Days, _ = parseDays(csv(days))
	t.Since, t.UpdatedAt = dbkit.ParseTime(since), dbkit.ParseTime(up)
	return t, nil
}

func (s *store) targets(ctx context.Context) ([]target, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+targetCols+` FROM targets ORDER BY name`)
	return each(rows, err, readTarget)
}

func (s *store) target(ctx context.Context, id int64) (target, error) {
	return readTarget(s.db.QueryRowContext(ctx, s.q(`SELECT `+targetCols+` FROM targets WHERE id = ?`), id))
}

func (s *store) targetNamed(ctx context.Context, name string) (target, error) {
	return readTarget(s.db.QueryRowContext(ctx, s.q(`SELECT `+targetCols+` FROM targets WHERE name = ?`), name))
}

var (
	errTaken = errors.New("the name is taken")
	errBusy  = errors.New("a round is running")
)

func onOff(b bool) int {
	if b {
		return 1
	}
	return 0
}

// saveTarget adds a target (ID 0) or changes one. A changed schedule counts from now on, and a
// target that is switched off loses what waits in the queue.
func (s *store) saveTarget(ctx context.Context, t target, by string, now time.Time) (target, error) {
	err := s.inTx(ctx, func(tx *sql.Tx) error {
		var other int64
		err := tx.QueryRowContext(ctx, s.q(`SELECT id FROM targets WHERE name = ? AND id <> ?`), t.Name, t.ID).Scan(&other)
		if err == nil {
			return errTaken
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if t.ID == 0 {
			return tx.QueryRowContext(ctx, s.q(`INSERT INTO targets (name, url, address, enabled, days, start_at, profile, schedule_since, created_by, created_at, updated_by, updated_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING id`), t.Name, t.URL, t.Address, onOff(t.Enabled), daysText(t.Days), t.At, t.Profile,
				dbTime(now), by, dbTime(now), by, dbTime(now)).Scan(&t.ID)
		}
		old, err := readTarget(tx.QueryRowContext(ctx, s.q(`SELECT `+targetCols+` FROM targets WHERE id = ?`), t.ID))
		if err != nil {
			return err
		}
		since := old.Since
		if old.At != t.At || !slices.Equal(old.Days, t.Days) || (t.Enabled && !old.Enabled) {
			since = now
		}
		if _, err := tx.ExecContext(ctx, s.q(`UPDATE targets SET name = ?, url = ?, address = ?, enabled = ?, days = ?, start_at = ?, profile = ?, schedule_since = ?,
			updated_by = ?, updated_at = ? WHERE id = ?`), t.Name, t.URL, t.Address, onOff(t.Enabled), daysText(t.Days), t.At, t.Profile, dbTime(since), by, dbTime(now), t.ID); err != nil {
			return err
		}
		if !t.Enabled {
			if _, err := tx.ExecContext(ctx, s.q(`UPDATE rounds SET status = ?, reason = ?, cancel_by = ?, finished_at = ? WHERE target_id = ? AND status = ?`),
				statusDone, wire.ReasonCanceled, by, dbTime(now), t.ID, statusQueued); err != nil {
				return err
			}
		}
		for _, table := range []string{"rounds", "findings"} { // the name is copied there
			if _, err := tx.ExecContext(ctx, s.q(`UPDATE `+table+` SET target = ? WHERE target_id = ?`), t.Name, t.ID); err != nil { // #nosec G202 -- two fixed names
				return err
			}
		}
		return nil
	})
	return t, err
}

// deleteTarget removes a target with its history. Not while it is being scanned.
func (s *store) deleteTarget(ctx context.Context, id int64) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM rounds WHERE target_id = ? AND status = ?`), id, statusRunning).Scan(&n); err != nil {
			return err
		} else if n > 0 {
			return errBusy
		}
		res, err := tx.ExecContext(ctx, s.q(`DELETE FROM targets WHERE id = ?`), id)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return errNotFound
		}
		for _, table := range []string{"rounds", "findings"} {
			if _, err := tx.ExecContext(ctx, s.q(`DELETE FROM `+table+` WHERE target_id = ?`), id); err != nil { // #nosec G202 -- two fixed names
				return err
			}
		}
		return nil
	})
}

// The profiles: how hard a scan pushes. Two come with the app; the file's limits hold for all.

type profile struct {
	wire.Profile
	UpdatedBy string
	UpdatedAt time.Time
}

var seeds = []wire.Profile{
	{Name: "light", Rate: 5, Concurrency: 2, TimeoutSeconds: 10, Retries: 1, MaxMinutes: 60, Severities: wire.Severities},
	{Name: "normal", Rate: 10, Concurrency: 5, TimeoutSeconds: 10, Retries: 1, MaxMinutes: 45, Severities: wire.Severities},
}

func (s *store) seedProfiles(ctx context.Context, now time.Time) error {
	var n int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM profiles`).Scan(&n); err != nil || n > 0 {
		return err
	}
	for _, p := range seeds {
		if err := s.saveProfile(ctx, p, "valida", now); err != nil {
			return err
		}
	}
	return nil
}

// limits are the file's ceilings (scan.*): the page cannot go above them.
func (l live) hold(p wire.Profile) wire.Profile {
	p.Rate = min(p.Rate, l.maxRate)
	p.Concurrency = min(p.Concurrency, l.maxConcurrency)
	p.MaxMinutes = min(p.MaxMinutes, l.maxMinutes)
	return p
}

func checkProfile(p wire.Profile, l live) (wire.Profile, fieldErrors) {
	e := fieldErrors{}
	p.Name = strings.ToLower(strings.TrimSpace(p.Name))
	if !safeName.MatchString(p.Name) {
		e.add("name", "name")
	}
	between := func(field string, v, low, high int) {
		if v < low || v > high {
			e.add(field, "range")
		}
	}
	between("rate", p.Rate, 1, l.maxRate)
	between("concurrency", p.Concurrency, 1, l.maxConcurrency)
	between("timeout_seconds", p.TimeoutSeconds, 1, 60)
	between("retries", p.Retries, 0, 3)
	between("max_minutes", p.MaxMinutes, 5, l.maxMinutes)
	sev := []string{}
	for _, v := range wire.Severities { // in order, without repeats
		if slices.Contains(p.Severities, v) {
			sev = append(sev, v)
		}
	}
	if len(sev) == 0 || slices.ContainsFunc(p.Severities, func(v string) bool { return !slices.Contains(sev, v) }) {
		e.add("severities", "severities")
	}
	p.Severities = sev
	if len(p.ExcludeTags) > 50 || slices.ContainsFunc(p.ExcludeTags, func(v string) bool { return !scan.SafeTag(v) }) {
		e.add("exclude_tags", "list")
	}
	if len(p.ExcludeTemplates) > 200 || slices.ContainsFunc(p.ExcludeTemplates, func(v string) bool { return !scan.SafeTemplate(v) }) {
		e.add("exclude_templates", "list")
	}
	return p, e
}

const profileCols = `name, rate, concurrency, timeout_seconds, retries, max_minutes, severities, exclude_tags, exclude_templates, updated_by, updated_at`

func readProfile(r scanRow) (profile, error) {
	var (
		p             profile
		sev, tags, id string
		up            sql.NullString
	)
	if err := r.Scan(&p.Name, &p.Rate, &p.Concurrency, &p.TimeoutSeconds, &p.Retries, &p.MaxMinutes, &sev, &tags, &id, &p.UpdatedBy, &up); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			err = errNotFound
		}
		return p, err
	}
	p.Severities, p.ExcludeTags, p.ExcludeTemplates, p.UpdatedAt = csv(sev), csv(tags), csv(id), dbkit.ParseTime(up)
	return p, nil
}

func (s *store) profiles(ctx context.Context) ([]profile, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+profileCols+` FROM profiles ORDER BY rate, name`)
	return each(rows, err, readProfile)
}

func (s *store) profile(ctx context.Context, q querier, name string) (profile, error) {
	return readProfile(q.QueryRowContext(ctx, s.q(`SELECT `+profileCols+` FROM profiles WHERE name = ?`), name))
}

func (s *store) saveProfile(ctx context.Context, p wire.Profile, by string, now time.Time) error {
	_, err := s.db.ExecContext(ctx, s.q(`INSERT INTO profiles (`+profileCols+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (name) DO UPDATE SET rate = excluded.rate, concurrency = excluded.concurrency, timeout_seconds = excluded.timeout_seconds, retries = excluded.retries,
		max_minutes = excluded.max_minutes, severities = excluded.severities, exclude_tags = excluded.exclude_tags, exclude_templates = excluded.exclude_templates,
		updated_by = excluded.updated_by, updated_at = excluded.updated_at`),
		p.Name, p.Rate, p.Concurrency, p.TimeoutSeconds, p.Retries, p.MaxMinutes, strings.Join(p.Severities, ","), strings.Join(p.ExcludeTags, ","),
		strings.Join(p.ExcludeTemplates, ","), by, dbTime(now))
	return err
}

// deleteProfile removes a profile no target uses.
func (s *store) deleteProfile(ctx context.Context, name string) error {
	return s.inTx(ctx, func(tx *sql.Tx) error {
		var n int
		if err := tx.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM targets WHERE profile = ?`), name).Scan(&n); err != nil {
			return err
		} else if n > 0 {
			return errBusy
		}
		_, err := tx.ExecContext(ctx, s.q(`DELETE FROM profiles WHERE name = ?`), name)
		return err
	})
}
