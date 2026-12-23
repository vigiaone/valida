package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// When a target is scanned: its weekdays and an hour, inside the window the file allows. A slot
// that passed while nothing was running is not made up for later: the scan would land in the
// middle of the day.

// clock is "02:30" as minutes after midnight.
func clock(s string) (int, error) {
	t, err := time.Parse("15:04", s)
	if err != nil || len(s) != 5 {
		return 0, fmt.Errorf("%q is not a time like 02:30", s)
	}
	return t.Hour()*60 + t.Minute(), nil
}

func clockText(min int) string { return fmt.Sprintf("%02d:%02d", min/60, min%60) }

// window is the part of the day scans may run in. from > to crosses midnight.
type window struct{ from, to int }

func (w window) contains(min int) bool {
	if w.from <= w.to {
		return min >= w.from && min < w.to
	}
	return min >= w.from || min < w.to
}

func (w window) open(t time.Time) bool { return w.contains(t.Hour()*60 + t.Minute()) }

// end is when the window t is in closes.
func (w window) end(t time.Time) time.Time {
	e := time.Date(t.Year(), t.Month(), t.Day(), w.to/60, w.to%60, 0, 0, t.Location())
	if !e.After(t) {
		e = time.Date(t.Year(), t.Month(), t.Day()+1, w.to/60, w.to%60, 0, 0, t.Location())
	}
	return e
}

func (w window) String() string {
	return clockText(w.from) + "–" + clockText(w.to)
}

// parseDays reads "1,3" (0 is Sunday), sorted and without repeats.
func parseDays(s []string) ([]time.Weekday, error) {
	out := []time.Weekday{}
	for _, v := range s {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 6 {
			return nil, fmt.Errorf("%q is not a weekday (0 to 6, 0 is Sunday)", v)
		}
		if d := time.Weekday(n); !slices.Contains(out, d) {
			out = append(out, d)
		}
	}
	slices.Sort(out)
	return out, nil
}

func daysText(ds []time.Weekday) string {
	out := []string{}
	for _, d := range ds {
		out = append(out, strconv.Itoa(int(d)))
	}
	return strings.Join(out, ",")
}

// slot is the target's nearest scheduled time: the last one up to now (dir -1), or the next (+1).
func (t target) slot(now time.Time, loc *time.Location, dir int) (time.Time, bool) {
	min, err := clock(t.At)
	if err != nil || len(t.Days) == 0 {
		return time.Time{}, false
	}
	now = now.In(loc)
	for i := range 8 {
		d := time.Date(now.Year(), now.Month(), now.Day()+dir*i, min/60, min%60, 0, 0, loc)
		if slices.Contains(t.Days, d.Weekday()) && (dir < 0) == !d.After(now) {
			return d, true
		}
	}
	return time.Time{}, false
}
