package main

import (
	"context"
	"errors"
	"slices"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/valida/internal/wire"
)

// What the pages and the API both show and do.

// targetView is a target with how it stands.
type targetView struct {
	target
	Next  time.Time
	Last  round // the last finished scan; ID 0 when there is none
	Valid round // the last one that counts
	Open  counts
}

// Outcome is a round in one word: queued, running, valid, missed, canceled or invalid.
func (r round) Outcome() string {
	switch {
	case r.Status != statusDone:
		return r.Status
	case r.Valid:
		return "valid"
	case r.Reason == wire.ReasonLate:
		return "missed"
	case r.Reason == wire.ReasonCanceled:
		return "canceled"
	}
	return "invalid"
}

// failing: the last scan says nothing about the target, and it was not a person who stopped it.
func (v targetView) Failing() bool {
	return v.Enabled && v.Last.ID != 0 && !v.Last.Valid && v.Last.Reason != wire.ReasonCanceled
}

func (s *server) targetViews(ctx context.Context) ([]targetView, error) {
	ts, err := s.st.targets(ctx)
	if err != nil {
		return nil, err
	}
	last, err := s.st.latest(ctx, wire.KindScan, false)
	if err != nil {
		return nil, err
	}
	valid, err := s.st.latest(ctx, wire.KindScan, true)
	if err != nil {
		return nil, err
	}
	now := s.now()
	open, err := s.st.openCounts(ctx, s.st.db, now)
	if err != nil {
		return nil, err
	}
	out := []targetView{}
	for _, t := range ts {
		v := targetView{target: t, Last: last[t.ID], Valid: valid[t.ID], Open: open[t.ID]}
		if t.Enabled {
			v.Next, _ = t.slot(now, s.settings().loc, 1)
		}
		out = append(out, v)
	}
	return out, nil
}

func (s *server) targetView(ctx context.Context, id int64) (targetView, error) {
	vs, err := s.targetViews(ctx)
	if err != nil {
		return targetView{}, err
	}
	i := slices.IndexFunc(vs, func(v targetView) bool { return v.ID == id })
	if i < 0 {
		return targetView{}, errNotFound
	}
	return vs[i], nil
}

// dash is the first page and the API's summary.
type dash struct {
	Targets  []targetView // those that need a look first
	Enabled  int
	Failing  int
	Open     counts
	Accepted int
	Waiting  []round // running and queued
	Next     time.Time
	NextName string

	Scanner   time.Time // when it last asked for work
	ScannerOK bool
	Tools     string // its nuclei and templates
	Window    string
	Stopped   string // a text key after a button
}

func (s *server) dashboard(ctx context.Context) (dash, error) {
	d := dash{Window: s.settings().window.String()}
	var err error
	if d.Targets, err = s.targetViews(ctx); err != nil {
		return d, err
	}
	now := s.now()
	for _, v := range d.Targets {
		if v.Enabled {
			d.Enabled++
		}
		if v.Failing() {
			d.Failing++
		}
		d.Open.Critical += v.Open.Critical
		d.Open.High += v.Open.High
		d.Open.Medium += v.Open.Medium
		d.Open.Low += v.Open.Low
		if !v.Next.IsZero() && (d.Next.IsZero() || v.Next.Before(d.Next)) {
			d.Next, d.NextName = v.Next, v.Name
		}
	}
	weight := func(v targetView) int {
		w := v.Open.Critical*1000 + v.Open.High*100 + v.Open.Medium*10 + v.Open.Low
		if v.Failing() {
			w += 1_000_000
		}
		return w
	}
	slices.SortStableFunc(d.Targets, func(a, b targetView) int { return weight(b) - weight(a) })
	if _, d.Accepted, err = s.st.findings(ctx, findingFilter{State: "accepted"}, now, 1, 0); err != nil {
		return d, err
	}
	if d.Waiting, err = s.st.waiting(ctx); err != nil {
		return d, err
	}
	d.Scanner, d.Tools, err = s.st.pulse(ctx, pulseScanner)
	d.ScannerOK = !d.Scanner.IsZero() && now.Sub(d.Scanner) <= scannerLate
	return d, err
}

// checkedTarget is checkTarget plus what needs the database: the profile must exist.
func (s *server) checkedTarget(ctx context.Context, t target, days []string) (target, fieldErrors, error) {
	ds, derr := parseDays(days)
	t.Days = ds
	t, bad := checkTarget(t, s.settings())
	if derr != nil {
		bad.add("days", "days")
	}
	if t.Profile != "" {
		if _, err := s.st.profile(ctx, s.st.db, t.Profile); errors.Is(err, errNotFound) {
			bad.add("profile", "profile")
		} else if err != nil {
			return t, bad, err
		}
	}
	return t, bad, nil
}

var errOutside = errors.New("outside the window")

// runNow queues a scan by hand. During the day somebody has to say that they mean it.
func (s *server) runNow(ctx context.Context, t target, by string, outside bool) (int64, error) {
	now, l := s.now(), s.settings()
	if !outside && !l.window.open(now.In(l.loc)) {
		return 0, errOutside
	}
	return s.st.ask(ctx, t, wire.KindScan, by, now)
}
