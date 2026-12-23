package main

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/report"
	"gitlab.gutocarvalho.net/open/vigia/valida/internal/wire"
)

// Reporting (report.go) is off by default and refuses what would send a secret elsewhere or
// leave a headless app with nobody watching it.
func TestReporting(t *testing.T) {
	c := defaultConfig()
	if c.VigiaCentral.Enabled() || c.headless() {
		t.Fatal("reporting must be off by default")
	}
	if err := startReporting(context.Background(), c, nil, ":8080", nil); err != nil {
		t.Fatalf("off: %v", err)
	}
	for body, want := range map[string]string{
		"panel: false\n": "needs vigia_central",
		"vigia_central: {url: https://c.example, token_env: " + envPrefix + "_SECRET}\n": "VIGIA_CENTRAL_", // not another of the app's secrets
		"vigia_central: {token_env: VIGIA_CENTRAL_TOKEN}\n":                              "without url",
	} {
		_, err := parseConfig([]byte(body))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", body, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the error echoes a value: %v", err)
		}
	}
	hl, err := parseConfig([]byte("vigia_central: {url: \"http://127.0.0.1:1\", token_env: VIGIA_CENTRAL_TOKEN}\npanel: false\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := refuseHeadlessPanel(hl); err == nil {
		t.Error("a headless installation started the panel")
	}
	if err := refuseHeadlessPanel(defaultConfig()); err != nil {
		t.Error(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	t.Setenv("VIGIA_CENTRAL_TOKEN", "")
	if err := startReporting(ctx, hl, nil, "127.0.0.1:0", nil); err == nil {
		t.Error("an empty token variable was accepted")
	}
	t.Setenv("VIGIA_CENTRAL_TOKEN", "t")
	st, err := openStore(testDB(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := startReporting(ctx, hl, st.db, ":8080", nil); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Errorf("headless on every address: %v", err)
	}
}

// TestPulse: the headless health's own check is the worker's last tick.
func TestPulse(t *testing.T) {
	st, err := openStore(testDB(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	w := &worker{st: st, cfg: defaultConfig(), now: func() time.Time { return now }, logw: io.Discard}
	if err := w.pulse(); err == nil {
		t.Fatal("pulse before any tick")
	}
	w.runner().TickOnce(context.Background())
	if err := w.pulse(); err != nil {
		t.Fatalf("pulse right after a tick: %v", err)
	}
	now = now.Add(time.Hour)
	if err := w.pulse(); err == nil {
		t.Fatal("pulse an hour later")
	}
}

// Each finished scan is queued once, a missed one too, with counts only.
func TestReportRounds(t *testing.T) {
	a := newApp(t, "")
	x := a.add(t, "x")
	a.w.report = a.w.queueRounds
	a.scanned(t, x, "", []string{"secret-template"})
	a.scanned(t, x, wire.ReasonSlow, nil)
	if _, err := a.st.ask(t.Context(), x, wire.KindScan, "ana", a.now); err != nil { // still running: not yet
		t.Fatal(err)
	}
	a.claim(t)
	for range 2 {
		a.tick()
	}
	rows, err := a.st.db.Query(`SELECT key, data FROM report_queue ORDER BY id`)
	type item struct{ key, data string }
	got, err := each(rows, err, func(r scanRow) (v item, err error) { err = r.Scan(&v.key, &v.data); return })
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %+v", err, got)
	}
	var v report.ValidaRound
	if err := json.Unmarshal([]byte(got[1].data), &v); err != nil {
		t.Fatal(err)
	}
	if v.Target != "x" || v.Valid || v.Reason != wire.ReasonSlow || v.Trigger != "manual" || v.Open != 1 || v.BySeverity["high"] != 1 || v.Next == nil {
		t.Fatalf("%+v", v)
	}
	for _, i := range got {
		if strings.Contains(i.data, "secret-template") || strings.Contains(i.data, "example.org") {
			t.Fatalf("more than counts left: %s", i.data)
		}
	}
}
