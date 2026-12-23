package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/valida/internal/scan"
	"gitlab.gutocarvalho.net/open/vigia/valida/internal/wire"
)

const (
	noTOTP  = "auth: {providers: [{id: local, type: local, totp_level: \"off\"}]}\n"
	appYAML = "timezone: UTC\ntargets: {domains: [example.org, test.invalid], internal: [svc.cluster.local]}\n" + noTOTP
)

// A Wednesday, inside the window (01:00-06:00).
var night = time.Date(2026, 12, 23, 2, 0, 0, 0, time.UTC)

// app is a fixture with a clock.
type app struct {
	*fixture
	now time.Time
	w   *worker
}

func newApp(t *testing.T, level string) *app {
	t.Helper()
	a := &app{fixture: newFixture(t, appYAML, level), now: night}
	a.s.now = func() time.Time { return a.now }
	a.w = &worker{st: a.st, cfg: a.s.cfg, now: a.s.now, logw: io.Discard}
	return a
}

func (a *app) tick() { a.w.work(context.Background(), a.now) }

// add makes a target scanned on Wednesdays at 02:00 from tomorrow on (Since is now).
func (a *app) add(t *testing.T, name string) target {
	t.Helper()
	tg, bad, err := a.s.checkedTarget(t.Context(), target{Name: name, URL: "https://" + name + ".example.org", Enabled: true, At: "02:00", Profile: "light"}, []string{"3"})
	if err != nil || len(bad) > 0 {
		t.Fatal(err, bad)
	}
	tg, err = a.st.saveTarget(t.Context(), tg, "test", a.now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func (a *app) claim(t *testing.T) *wire.Job {
	t.Helper()
	j, err := a.st.claim(t.Context(), wire.KindScan, a.s.settings(), a.now)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

// deliver hands in a result: the templates found, and those covered when it is valid.
func (a *app) deliver(t *testing.T, j *wire.Job, reason string, found []string, covered ...string) round {
	t.Helper()
	w := wire.Result{Claim: j.Claim, Valid: reason == "", Reason: reason, Requests: 1000, Planned: 1000, Covered: covered}
	for _, f := range found {
		w.Findings = append(w.Findings, wire.Finding{Template: f, Name: f, Severity: "high", Path: "/"})
	}
	if err := checkResult(w); err != nil {
		t.Fatal(err)
	}
	r, err := a.st.finish(t.Context(), j.ID, w, a.now)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// scanned asks for a scan by hand, claims it and delivers.
func (a *app) scanned(t *testing.T, tg target, reason string, found []string, covered ...string) round {
	t.Helper()
	if _, err := a.st.ask(t.Context(), tg, wire.KindScan, "ana", a.now); err != nil {
		t.Fatal(err)
	}
	return a.deliver(t, a.claim(t), reason, found, covered...)
}

func (a *app) lastRound(t *testing.T, id int64) round {
	t.Helper()
	rs, _, err := a.st.rounds(t.Context(), id, 1, 0)
	if err != nil || len(rs) == 0 {
		t.Fatalf("no round: %v", err)
	}
	return rs[0]
}

// The schedule: each slot once, one scan at a time, and never after the hours for scans.
func TestSchedule(t *testing.T) {
	a := newApp(t, "")
	x, y := a.add(t, "x"), a.add(t, "y")
	a.tick()
	a.tick()
	if ws, _ := a.st.waiting(t.Context()); len(ws) != 2 {
		t.Fatalf("queued: %+v", ws)
	}
	j := a.claim(t)
	if j == nil || j.Target.Name != "x" || j.Deadline != night.Add(time.Hour) || j.Profile.Rate != 5 {
		t.Fatalf("job: %+v", j)
	}
	if again := a.claim(t); again != nil {
		t.Fatalf("two scans at the same time: %+v", again)
	}
	a.now = night.Add(3*time.Hour + 30*time.Minute) // 05:30: half an hour is left
	if _, err := a.st.progress(t.Context(), j.ID, wire.Progress{Claim: j.Claim}, a.now); err != nil {
		t.Fatal(err)
	}
	a.deliver(t, j, "", nil)
	if j = a.claim(t); j == nil || j.Target.Name != "y" || j.Deadline != time.Date(2026, 12, 23, 6, 0, 0, 0, time.UTC) {
		t.Fatalf("the second ends with the window: %+v", j)
	}
	a.deliver(t, j, "", nil)
	a.tick()
	if ws, _ := a.st.waiting(t.Context()); len(ws) != 0 {
		t.Fatalf("a slot ran twice: %+v", ws)
	}
	// a week later nobody is there at two o'clock: missed, written down once, not run at three
	a.now = night.AddDate(0, 0, 7).Add(time.Hour)
	a.tick()
	a.tick()
	if r := a.lastRound(t, x.ID); r.Outcome() != "missed" || !r.Scheduled() {
		t.Fatalf("missed: %+v", r)
	}
	if _, n, _ := a.st.rounds(t.Context(), x.ID, 10, 0); n != 2 || a.claim(t) != nil {
		t.Fatalf("%d rounds", n)
	}
	// queued in time but still waiting when the window is about to close: it does not start
	a.now = night.AddDate(0, 0, 14)
	a.tick()
	a.now = a.now.Add(3*time.Hour + 55*time.Minute)
	if j := a.claim(t); j != nil {
		t.Fatalf("started five minutes before the end: %+v", j)
	}
	if r := a.lastRound(t, y.ID); r.Outcome() != "missed" {
		t.Fatalf("left over: %+v", r)
	}
	// a new schedule does not count for the past; a paused target has none
	a.now = night.AddDate(0, 0, 21)
	x.At = "01:50"
	if _, err := a.st.saveTarget(t.Context(), x, "test", a.now); err != nil {
		t.Fatal(err)
	}
	y.Enabled = false
	if _, err := a.st.saveTarget(t.Context(), y, "test", a.now); err != nil {
		t.Fatal(err)
	}
	a.tick()
	if ws, _ := a.st.waiting(t.Context()); len(ws) != 0 {
		t.Fatalf("queued for a schedule that was not there: %+v", ws)
	}
}

// Many ask at the same instant: the database lets one through.
func TestOneAtATime(t *testing.T) {
	a := newApp(t, "")
	for _, n := range []string{"a", "b", "c", "d"} {
		a.add(t, n)
	}
	var planners, claimers sync.WaitGroup
	for range 4 {
		planners.Go(func() {
			if _, err := a.st.plan(context.Background(), a.s.settings(), a.now); err != nil {
				t.Error(err)
			}
		})
	}
	planners.Wait()
	var got atomic.Int32
	for range 8 {
		claimers.Go(func() {
			j, err := a.st.claim(context.Background(), wire.KindScan, a.s.settings(), a.now)
			if err != nil {
				t.Error(err)
			}
			if j != nil {
				got.Add(1)
			}
		})
	}
	claimers.Wait()
	if ws, _ := a.st.waiting(t.Context()); len(ws) != 4 || got.Load() != 1 {
		t.Fatalf("%d rounds, %d claimed", len(ws), got.Load())
	}
}

// A silent scanner loses the round: it ends as lost, is not run again, and a late result is refused.
func TestLostScanner(t *testing.T) {
	a := newApp(t, "")
	x := a.add(t, "x")
	a.tick()
	j := a.claim(t)
	a.now = a.now.Add(2 * time.Minute)
	if cancel, err := a.st.progress(t.Context(), j.ID, wire.Progress{Claim: j.Claim, Requests: 5, Planned: 10}, a.now); err != nil || cancel {
		t.Fatal(cancel, err)
	}
	if r := a.lastRound(t, x.ID); r.Percent() != 50 {
		t.Fatalf("progress: %+v", r)
	}
	if _, err := a.st.progress(t.Context(), j.ID, wire.Progress{Claim: "somebody else"}, a.now); err != errClaim {
		t.Fatalf("a wrong claim: %v", err)
	}
	a.now = a.now.Add(claimLease + time.Second)
	a.tick()
	if r := a.lastRound(t, x.ID); r.Reason != wire.ReasonLost || r.Valid || r.Status != statusDone {
		t.Fatalf("lost: %+v", r)
	}
	if _, err := a.st.finish(t.Context(), j.ID, wire.Result{Claim: j.Claim, Valid: true}, a.now); err != errClaim {
		t.Fatalf("a late result: %v", err)
	}
	if a.claim(t) != nil {
		t.Fatal("run again")
	}
	if err := a.st.beat(t.Context(), "x", "", a.now); err != nil {
		t.Fatal(err)
	}
}

// Findings: only a valid scan that ran the same template closes one; what comes back is new.
func TestFindings(t *testing.T) {
	a := newApp(t, "")
	x := a.add(t, "x")
	state := func(tmpl string) string {
		t.Helper()
		fs, _, err := a.st.findings(t.Context(), findingFilter{State: "all"}, a.now, 100, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			if f.Template == tmpl {
				return f.State(a.now)
			}
		}
		return ""
	}
	if r := a.scanned(t, x, "", []string{"t1", "t2", "t2"}); r.New != 2 || r.Gone != 0 {
		t.Fatalf("first: %+v", r)
	}
	if r := a.scanned(t, x, wire.ReasonSlow, []string{"t3"}, "t1", "t2"); r.New != 1 || r.Gone != 0 || state("t1") != "open" {
		t.Fatalf("a scan that does not count closed something: %+v", r)
	}
	if r := a.scanned(t, x, "", []string{"t3"}, "t1"); r.Gone != 1 || state("t1") != "gone" || state("t2") != "open" {
		t.Fatalf("t2 was not looked for: %+v %s", r, state("t2"))
	}
	fs, n, _ := a.st.findings(t.Context(), findingFilter{State: findingOpen}, a.now, 10, 0)
	if n != 2 {
		t.Fatalf("open: %+v", fs)
	}
	if err := a.st.accept(t.Context(), fs[0].ID, "known", "ana", 30, a.now); err != nil {
		t.Fatal(err)
	}
	if c, _ := a.st.openCounts(t.Context(), a.st.db, a.now); c[x.ID].Total() != 1 {
		t.Fatalf("an accepted one counts: %+v", c)
	}
	a.now = a.now.AddDate(0, 0, 31)
	if c, _ := a.st.openCounts(t.Context(), a.st.db, a.now); c[x.ID].Total() != 2 {
		t.Fatalf("the acceptance did not end: %+v", c)
	}
	if r := a.scanned(t, x, "", []string{"t1", "t2", "t3"}, "t1", "t2", "t3"); r.New != 1 || state("t1") != "open" {
		t.Fatalf("back again is new: %+v", r)
	}
	if err := a.st.accept(t.Context(), 9999, "x", "ana", 1, a.now); err != errNotFound {
		t.Fatal(err)
	}
	// old rounds go, never a target's last ones
	if n, err := a.st.prune(t.Context(), a.now.AddDate(0, 0, 1)); err != nil || n != 2 {
		t.Fatalf("pruned %d: %v", n, err)
	}
	if r := a.lastRound(t, x.ID); !r.Valid {
		t.Fatalf("the last one went: %+v", r)
	}
}

func TestCheckTarget(t *testing.T) {
	c, err := parseConfig([]byte(appYAML))
	if err != nil {
		t.Fatal(err)
	}
	ok := target{Name: "app", URL: "https://app.example.org", Address: "tls:app.ns.svc.cluster.local:443", At: "01:30", Days: []time.Weekday{1}, Profile: "light"}
	if got, bad := checkTarget(ok, c.live()); len(bad) > 0 || got.URL != ok.URL {
		t.Fatalf("%v", bad)
	}
	for _, u := range []string{"", "app.example.org", "ftp://app.example.org", "https://app.example.org/x", "https://app.example.org?q", "https://u:p@app.example.org", "https://127.0.0.1", "https://[::1]",
		"https://example.com", "https://notexample.org", "https://app.example.org.evil.com", "https://app.example.org:99999", "https://-x.example.org", "https://app.example.org#a", "https://localhost"} {
		v := ok
		v.URL = u
		if _, bad := checkTarget(v, c.live()); bad["url"] == "" {
			t.Errorf("accepted %q", u)
		}
	}
	for _, addr := range []string{"app", "app.ns.svc.cluster.local", "10.0.0.1:80", "[::1]:80", "db.example.org:5432", "svc.cluster.local.evil.com:80", "app.ns.svc.cluster.local:0", "http://app.ns.svc.cluster.local:80",
		"tls:tls:app.ns.svc.cluster.local:80", "0x7f.1:80", "kubernetes.default.svc.cluster.localx:443"} {
		v := ok
		v.Address = addr
		if _, bad := checkTarget(v, c.live()); bad["address"] == "" {
			t.Errorf("accepted address %q", addr)
		}
	}
	for at, want := range map[string]string{"06:00": "window", "14:00": "window", "2:00": "at", "": "at", "25:00": "at"} {
		v := ok
		v.At = at
		if _, bad := checkTarget(v, c.live()); bad["at"] != want {
			t.Errorf("at %q: %v", at, bad)
		}
	}
}

func TestWindow(t *testing.T) {
	late := window{23 * 60, 5 * 60} // crosses midnight
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, time.UTC) }
	for _, c := range []struct {
		w    window
		at   time.Time
		open bool
		end  time.Time
	}{
		{window{60, 360}, at(23, 1, 0), true, at(23, 6, 0)},
		{window{60, 360}, at(23, 6, 0), false, at(24, 6, 0)},
		{late, at(23, 23, 30), true, at(24, 5, 0)},
		{late, at(24, 4, 59), true, at(24, 5, 0)},
		{late, at(24, 12, 0), false, at(25, 5, 0)},
	} {
		if c.w.open(c.at) != c.open || !c.w.end(c.at).Equal(c.end) {
			t.Errorf("%s at %s: %v %s", c.w, c.at, c.w.open(c.at), c.w.end(c.at))
		}
	}
	tg := target{Days: []time.Weekday{3}, At: "02:00"}
	if s, ok := tg.slot(night, time.UTC, -1); !ok || !s.Equal(night) {
		t.Errorf("the slot of this minute: %v %v", s, ok)
	}
	if s, ok := tg.slot(night, time.UTC, 1); !ok || !s.Equal(night.AddDate(0, 0, 7)) {
		t.Errorf("the next one: %v %v", s, ok)
	}
	if s, ok := tg.slot(night.Add(-time.Minute), time.UTC, -1); !ok || !s.Equal(night.AddDate(0, 0, -7)) {
		t.Errorf("a minute before: %v %v", s, ok)
	}
}

// The file is the ceiling also for what was saved before it was lowered.
func TestClaimHoldsToTheFile(t *testing.T) {
	a := newApp(t, "")
	x := a.add(t, "x")
	l := a.s.settings()
	l.maxRate, l.maxMinutes = 3, 20
	if _, err := a.st.ask(t.Context(), x, wire.KindScan, "ana", a.now); err != nil {
		t.Fatal(err)
	}
	j, err := a.st.claim(t.Context(), wire.KindScan, l, a.now)
	if err != nil || j.Profile.Rate != 3 || !j.Deadline.Equal(a.now.Add(20*time.Minute)) {
		t.Fatalf("%v %+v", err, j)
	}
	a.deliver(t, j, "", nil)
	if _, err := a.st.ask(t.Context(), x, wire.KindScan, "ana", a.now); err != nil {
		t.Fatal(err)
	}
	l.domains = []string{"other.org"}
	if j, err := a.st.claim(t.Context(), wire.KindScan, l, a.now); err != nil || j != nil {
		t.Fatalf("scanned a domain the file no longer has: %v %+v", err, j)
	}
	if r := a.lastRound(t, x.ID); r.Reason != wire.ReasonAddress {
		t.Fatalf("%+v", r)
	}
}

func TestAPI(t *testing.T) {
	a := newApp(t, "editor")
	reader, writer, scanner := a.token(t), a.token(t, "read", scopeTargets), a.token(t, scopeScan)
	call := func(method, path, tok, body string, want int) string {
		t.Helper()
		res, b := a.api(method, "/api/v1"+path, tok, body)
		if res.StatusCode != want {
			t.Fatalf("%s %s: %d, want %d: %s", method, path, res.StatusCode, want, b)
		}
		return b
	}
	put := `{"url":"https://app.example.org","enabled":true,"days":[3],"at":"02:00","profile":"light"}`
	call("GET", "/targets", "", "", 401)
	call("GET", "/nope", "", "", 401)
	call("PUT", "/targets/app", reader, put, 403)
	call("PUT", "/targets/app", scanner, put, 403)
	call("POST", "/scanner/claim", writer, `{"kind":"scan"}`, 403)
	call("PUT", "/targets/app", writer, put, 201)
	call("PUT", "/targets/app", writer, put, 200)
	if b := call("PUT", "/targets/bad", writer, `{"url":"https://evil.com","at":"12:00","days":[9],"profile":"none"}`, 422); !strings.Contains(b, `"domain"`) || !strings.Contains(b, `"window"`) || !strings.Contains(b, `"days"`) || !strings.Contains(b, `"profile"`) {
		t.Fatalf("fields: %s", b)
	}
	for _, body := range []string{`{"extra":1}`, `not json`, put + put} {
		call("PUT", "/targets/app", writer, body, 400)
	}
	// a session reads, never writes
	if res, _ := a.get(a.client, "/api/v1/targets"); res.StatusCode != 200 {
		t.Fatalf("session read: %d", res.StatusCode)
	}
	req, _ := http.NewRequest("PUT", a.ts.URL+"/api/v1/targets/app", strings.NewReader(put))
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	if res, _ := a.do(a.client, req); res.StatusCode != 401 && res.StatusCode != 403 {
		t.Fatalf("a session wrote: %d", res.StatusCode)
	}

	call("POST", "/targets/nope/rounds", writer, `{}`, 404)
	call("POST", "/targets/app/rounds", writer, `{}`, 202)
	if b := call("POST", "/targets/app/rounds", writer, `{}`, 409); !strings.Contains(b, codeBusy) {
		t.Fatal(b)
	}
	var claimed struct{ Job *wire.Job }
	b := call("POST", "/scanner/claim", scanner, `{"kind":"scan","nuclei_version":"3.0.0","templates_version":"v1"}`, 200)
	if err := json.Unmarshal([]byte(b), &claimed); err != nil || claimed.Job == nil || claimed.Job.Target.URL != "https://app.example.org" {
		t.Fatalf("claim: %v %s", err, b)
	}
	call("DELETE", "/targets/app", writer, "", 409) // it runs
	id := itoa(claimed.Job.ID)
	for body, want := range map[string]int{`{"claim":"wrong"}`: 409, `{"claim":1}`: 400} {
		call("POST", "/scanner/rounds/"+id+"/heartbeat", scanner, body, want)
	}
	if b := call("POST", "/scanner/rounds/"+id+"/heartbeat", scanner, `{"claim":"`+claimed.Job.Claim+`","requests":10,"planned":100}`, 200); !strings.Contains(b, `"cancel": false`) {
		t.Fatal(b)
	}
	result := func(f string) string {
		return `{"claim":"` + claimed.Job.Claim + `","valid":true,"requests":200,"planned":200,"nuclei_version":"3.0.0","findings":[` + f + `],"covered":[]}`
	}
	for _, f := range []string{`{"template":"a b","severity":"high","path":"/"}`, `{"template":"t","severity":"info","path":"/"}`, `{"template":"t","severity":"high","path":"/?token=x"}`, `{"template":"t","severity":"high","path":"x"}`,
		`{"template":"t","severity":"high","path":"/","name":"a\nb"}`} {
		call("POST", "/scanner/rounds/"+id+"/result", scanner, result(f), 422)
	}
	call("POST", "/scanner/rounds/"+id+"/result", scanner, result(`{"template":"t","name":"<b>Exposed</b>","severity":"critical","path":"/.git/config"}`), 200)
	call("POST", "/scanner/rounds/"+id+"/result", scanner, result(""), 409)
	call("POST", "/scanner/rounds/0/result", scanner, result(""), 400)

	if b := call("GET", "/findings?target=app&severity=critical", reader, "", 200); !strings.Contains(b, `"path": "/.git/config"`) || !strings.Contains(b, `"total": 1`) {
		t.Fatal(b)
	}
	for _, q := range []string{"state=x", "severity=info", "target=nope", "limit=500"} {
		call("GET", "/findings?"+q, reader, "", 400)
	}
	if b := call("GET", "/rounds?target=app", reader, "", 200); !strings.Contains(b, `"valid": true`) || strings.Contains(b, claimed.Job.Claim) {
		t.Fatal(b)
	}
	if b := call("GET", "/targets?limit=1", reader, "", 200); !strings.Contains(b, `"critical": 1`) || !strings.Contains(b, `"next_at": "2026-12-30T02:00:00Z"`) {
		t.Fatal(b)
	}
	if b := call("GET", "/targets?offset=5", reader, "", 200); !strings.Contains(b, `"targets": []`) {
		t.Fatal(b)
	}
	if b := call("GET", "/summary", reader, "", 200); !strings.Contains(b, `"critical": 1`) {
		t.Fatal(b)
	}
	if b := call("GET", "/health", reader, "", 200); !strings.Contains(b, `"scanner"`) {
		t.Fatal(b)
	}
	if h := a.s.health(t.Context()); h.Checks["scanner"].Status != "ok" {
		t.Fatalf("%+v", h)
	}
	a.now = a.now.Add(10 * time.Hour)
	if h := a.s.health(t.Context()); h.Checks["scanner"].Status != "degraded" {
		t.Fatalf("%+v", h)
	}
	if b := call("POST", "/targets/app/rounds", writer, `{}`, 409); !strings.Contains(b, codeWindow) {
		t.Fatal(b)
	}
	call("POST", "/targets/app/rounds", writer, `{"outside_window":true}`, 202)
	call("DELETE", "/targets/app", writer, "", 200)
	call("DELETE", "/targets/app", writer, "", 404)
	if b := call("GET", "/findings?state=all", reader, "", 200); !strings.Contains(b, `"total": 0`) {
		t.Fatal(b)
	}
}

// Who may press what: administrators targets and profiles, editors the rest, viewers nothing.
func TestPagesByLevel(t *testing.T) {
	form := func(kv ...string) url.Values {
		v := url.Values{}
		for i := 0; i < len(kv); i += 2 {
			v.Add(kv[i], kv[i+1])
		}
		return v
	}
	save := form("name", "app", "url", "https://app.example.org", "days", "3", "at", "02:00", "profile", "light", "enabled", "1")
	prof := form("name", "slow", "rate", "1", "concurrency", "1", "timeout_seconds", "10", "retries", "1", "max_minutes", "90", "severities", "critical", "severities", "high", "exclude_tags", "wordpress, joomla")
	for level, want := range map[string][2]int{"viewer": {403, 403}, "editor": {200, 403}, "admin": {200, 200}} {
		t.Run(level, func(t *testing.T) {
			a := newApp(t, level)
			x := a.add(t, "x")
			r := a.scanned(t, x, "", []string{"t1"})
			fs, _, _ := a.st.findings(t.Context(), findingFilter{State: findingOpen}, a.now, 1, 0)
			id, fid := itoa(x.ID), itoa(fs[0].ID)
			do := func(path string, v url.Values, want int) {
				t.Helper()
				if res := a.post(a.client, path, v); res.StatusCode != want {
					t.Errorf("%s: %d, want %d", path, res.StatusCode, want)
				}
			}
			for _, p := range []string{"/", "/targets", "/targets/" + id, "/rounds", "/rounds/" + itoa(r.ID), "/findings?state=all", "/profiles"} {
				res, body := a.get(a.client, p)
				if res.StatusCode != 200 || strings.Contains(body, "<no value>") {
					t.Errorf("%s: %d", p, res.StatusCode)
				}
				if level == "viewer" && (strings.Contains(body, `/run"`) || strings.Contains(body, "/accept") || strings.Contains(body, "/targets/new")) {
					t.Errorf("%s shows a viewer a button", p)
				}
			}
			do("/targets/"+id+"/check", nil, want[0])
			do("/targets/"+id+"/run", nil, want[0])
			do("/findings/"+fid+"/accept", form("reason", "known", "days", "30"), want[0])
			do("/targets/"+id+"/pause", form("enabled", "0"), want[0])
			do("/targets", save, want[1])
			do("/targets/"+id, form("name", "x", "url", "https://x.example.org", "profile", "light"), want[1])
			do("/profiles", prof, want[1])
			do("/profiles/light", prof, want[1])
			do("/targets/"+id+"/delete", nil, want[1])
			if got, _ := a.st.target(t.Context(), x.ID); level == "viewer" && (!got.Enabled || got.ID == 0) {
				t.Error("a viewer changed the target")
			}
			req, _ := http.NewRequest("POST", a.ts.URL+"/targets/"+id+"/run", nil)
			req.Header.Set("Sec-Fetch-Site", "cross-site")
			if res, _ := a.do(a.client, req); res.StatusCode != 403 {
				t.Errorf("another site pressed a button: %d", res.StatusCode)
			}
		})
	}
}

func TestPagesInUse(t *testing.T) {
	a := newApp(t, "admin")
	x := a.add(t, "x")
	id := itoa(x.ID)
	see := func(path string, want ...string) string {
		t.Helper()
		res, body := a.get(a.client, path, "Accept-Language", "en")
		if res.StatusCode != 200 {
			t.Fatalf("%s: %d", path, res.StatusCode)
		}
		for _, w := range want {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %q", path, w)
			}
		}
		return body
	}
	// the day's hours: the button wants a tick, and the server too
	a.now = night.Add(10 * time.Hour)
	see("/targets/"+id, `name="outside"`, "Outside the hours")
	a.post(a.client, "/targets/"+id+"/run", nil)
	if ws, _ := a.st.waiting(t.Context()); len(ws) != 0 {
		t.Fatal("scanned outside the hours without a word")
	}
	a.post(a.client, "/targets/"+id+"/run", url.Values{"outside": {"1"}})
	j := a.claim(t)
	if j == nil {
		t.Fatal("the scan was not queued")
	}
	if _, err := a.st.progress(t.Context(), j.ID, wire.Progress{Claim: j.Claim, Requests: 25, Planned: 100, Latency: 12}, a.now); err != nil {
		t.Fatal(err)
	}
	see("/", "25%", `http-equiv="refresh"`)
	see("/rounds/"+itoa(j.ID), "25%", "/stop")
	a.post(a.client, "/rounds/"+itoa(j.ID)+"/stop", nil)
	if cancel, err := a.st.progress(t.Context(), j.ID, wire.Progress{Claim: j.Claim}, a.now); err != nil || !cancel {
		t.Fatalf("stop did not reach the scanner: %v %v", cancel, err)
	}
	see("/rounds/"+itoa(j.ID), "stopping")
	a.deliver(t, j, wire.ReasonCanceled, nil)
	r := a.scanned(t, x, wire.ReasonFailing, []string{"t1"})
	see("/rounds/"+itoa(r.ID), "Brake: the app stopped answering", "New in this round")
	if body := see("/", "Do not count"); strings.Contains(body, `http-equiv="refresh"`) {
		t.Error("the page reloads with nothing running")
	}
	// a queued one stops at once
	if _, err := a.st.ask(t.Context(), x, wire.KindScan, "ana", a.now); err != nil {
		t.Fatal(err)
	}
	q := a.lastRound(t, x.ID)
	a.post(a.client, "/rounds/"+itoa(q.ID)+"/stop", nil)
	if q = a.lastRound(t, x.ID); q.Outcome() != "canceled" || q.CancelBy != "local:ana" || q.Finished.IsZero() {
		t.Fatalf("%+v", q)
	}
	// forms come back with what is wrong
	res := a.post(a.client, "/targets", url.Values{"name": {"x"}, "url": {"https://x.example.org"}, "profile": {"light"}})
	if res.StatusCode != http.StatusConflict {
		t.Fatalf("a taken name: %d", res.StatusCode)
	}
	if res := a.post(a.client, "/targets", url.Values{"name": {"y"}, "url": {"https://evil.com"}, "profile": {"light"}}); res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("a foreign domain: %d", res.StatusCode)
	}
	if res := a.post(a.client, "/profiles", url.Values{"name": {"fast"}, "rate": {"100"}, "concurrency": {"1"}, "timeout_seconds": {"5"}, "retries": {"0"}, "max_minutes": {"30"}, "severities": {"high"}, "exclude_templates": {"-t /etc"}}); res.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("above the ceiling: %d", res.StatusCode)
	}
	a.post(a.client, "/profiles/light/delete", nil) // in use
	if _, err := a.st.profile(t.Context(), a.st.db, "light"); err != nil {
		t.Fatal("a profile in use was deleted")
	}
	for _, p := range []string{"/targets/999", "/targets/abc", "/rounds/999", "/profiles/none"} {
		if res, _ := a.get(a.client, p); res.StatusCode != 404 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
}

// The scanner's program against the real panel: it asks, tests a connection and hands in; it
// ends the round when told to, or when the round is no longer its own.
func TestScannerClient(t *testing.T) {
	a := newApp(t, "")
	tg := a.add(t, "x")
	tg.URL = "https://nowhere.test.invalid"
	if _, err := a.st.saveTarget(t.Context(), tg, "test", a.now); err != nil {
		t.Fatal(err)
	}
	c := &scannerClient{url: a.ts.URL + "/api/v1/scanner", token: a.token(t, scopeScan), http: a.ts.Client(), scan: &scan.Scanner{Version: "3.0.0"}, ask: time.Millisecond, beat: 5 * time.Millisecond, retry: time.Millisecond}
	if worked, err := c.once(t.Context(), wire.KindCheck); worked || err != nil {
		t.Fatal(worked, err)
	}
	if _, err := a.st.ask(t.Context(), tg, wire.KindCheck, "ana", a.now); err != nil {
		t.Fatal(err)
	}
	if worked, err := c.once(t.Context(), wire.KindCheck); !worked || err != nil {
		t.Fatal(worked, err)
	}
	if r, err := a.st.lastCheck(t.Context(), tg.ID); err != nil || r.Status != statusDone || r.Reason != wire.ReasonAddress {
		t.Fatalf("%v %+v", err, r)
	}
	if _, err := a.st.ask(t.Context(), tg, wire.KindScan, "ana", a.now); err != nil {
		t.Fatal(err)
	}
	j := a.claim(t)
	ended := func(j wire.Job) error {
		ctx, end := context.WithCancelCause(t.Context())
		defer end(nil)
		c.keep(ctx, end, j, &scan.Live{})
		return context.Cause(ctx)
	}
	if err := ended(wire.Job{ID: j.ID, Claim: "old"}); err != errClaim {
		t.Fatalf("a lost claim: %v", err)
	}
	if err := a.st.stop(t.Context(), j.ID, "ana", a.now); err != nil {
		t.Fatal(err)
	}
	if err := ended(*j); err != scan.ErrCanceled {
		t.Fatalf("stop: %v", err)
	}
	// a panel that restarts gets the result later; one that refuses it is not asked again
	var n atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) < 3 {
			w.WriteHeader(502)
			return
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	defer ts.Close()
	c.url, c.http = ts.URL, ts.Client()
	gone, stop := context.WithCancel(t.Context())
	stop() // the scanner is being stopped
	if err := c.handIn(gone, 1, wire.Result{}); err != nil || n.Load() != 3 {
		t.Fatalf("%v after %d", err, n.Load())
	}
}

func TestScannerRefusesADatabase(t *testing.T) {
	t.Setenv(envPrefix+"_DB", "postgres://x")
	var out strings.Builder
	if code := runScanner(&out); code != 2 || !strings.Contains(out.String(), "no database") {
		t.Fatalf("%d %q", code, out.String())
	}
	t.Setenv(envPrefix+"_DB", "")
	out.Reset()
	if code := runScanner(&out); code != 2 || !strings.Contains(out.String(), "scanner.url") {
		t.Fatalf("%d %q", code, out.String())
	}
}
