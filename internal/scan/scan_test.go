package scan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/valida/internal/wire"
)

// The test binary doubles as nuclei: a script sets FAKE_NUCLEI, which the scanner itself never
// passes on.
func TestMain(m *testing.M) {
	if mode := os.Getenv("FAKE_NUCLEI"); mode != "" {
		fakeNuclei(mode, os.Args[1:])
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func arg(args []string, name string) string {
	if i := slices.Index(args, name); i >= 0 && i+1 < len(args) {
		return args[i+1]
	}
	return ""
}

func fakeNuclei(mode string, args []string) {
	if slices.Contains(args, "-tl") {
		fmt.Println("http/exposures/git-config.yaml")
		return
	}
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "VALIDA_") {
			fmt.Fprintln(os.Stderr, "leaked", e)
			os.Exit(3)
		}
	}
	b, _ := os.ReadFile(arg(args, "-r"))
	ns := strings.TrimSpace(string(b))
	res := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", ns)
	}}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // a test
		DialContext: (&net.Dialer{Resolver: res}).DialContext}}
	stat := func(sent, total, errs int) {
		fmt.Fprintf(os.Stderr, `{"templates":"10","requests":"%d","total":"%d","errors":"%d"}`+"\n", sent, total, errs)
	}
	if _, err := res.LookupHost(context.Background(), "elsewhere.test"); err == nil {
		fmt.Fprintln(os.Stderr, "elsewhere.test resolved")
		os.Exit(4)
	}
	u, errs := arg(args, "-u"), 0
	n := 200
	if mode == "endless" {
		n = 1 << 30
	}
	for i := range n {
		r, err := c.Get(u + "/p" + strconv.Itoa(i))
		if err != nil {
			errs++
		} else {
			r.Body.Close()
		}
		if i%20 == 0 {
			stat(i, n, errs)
		}
		if mode == "endless" {
			time.Sleep(5 * time.Millisecond)
		}
	}
	line := `{"template-id":"git-config","matcher-name":"","matched-at":"` + u + `/.git/config?token=abc","info":{"name":"Git Config","severity":"medium"},"request":"SECRET"}` + "\n"
	_ = os.WriteFile(arg(args, "-o"), []byte(line+line+strings.Replace(line, "medium", "info", 1)), 0o600)
	switch mode {
	case "early":
		stat(200, 1000, 1)
	case "few":
		stat(12, 12, 0)
	case "errors":
		stat(200, 200, 50)
	case "crash":
		os.Exit(1)
	default:
		stat(200, 200, errs)
	}
}

func freePort(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, p, _ := net.SplitHostPort(l.Addr().String())
	return p
}

func scanner(t *testing.T, mode string) *Scanner {
	sh := filepath.Join(t.TempDir(), "nuclei")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sh, []byte("#!/bin/sh\nFAKE_NUCLEI="+mode+" exec '"+exe+"' \"$@\"\n"), 0o700); err != nil { // #nosec G306 -- a program
		t.Fatal(err)
	}
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".config", "nuclei"), 0o700); err != nil {
		t.Fatal(err)
	}
	return &Scanner{Nuclei: sh, Home: home, Version: "0.0.1", ProbeEvery: 30 * time.Millisecond, loopback: true,
		look: func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}}
}

func job(t *testing.T, scheme, address string) wire.Job {
	return wire.Job{ID: 1, Claim: "c", Kind: wire.KindScan, Deadline: time.Now().Add(40 * time.Second),
		Target:  wire.Target{Name: "app", URL: scheme + "://app.test:" + freePort(t), Address: address},
		Profile: wire.Profile{Rate: 100, Concurrency: 5, TimeoutSeconds: 5, MaxMinutes: 1, Severities: wire.Severities},
		Brake:   wire.Brake{SlowFactor: 5, SlowFloor: 150, Strikes: 3}, OpenTemplates: []string{"git-config", "CVE-1-1", "--bad"}}
}

func addr(s *httptest.Server) string { return strings.SplitN(s.URL, "://", 2)[1] }

func TestRounds(t *testing.T) {
	t.Setenv("VALIDA_SCAN_TOKEN", "never-in-nuclei")
	for _, c := range []struct {
		mode, scheme string
		upTLS        bool
		status       int
		valid        bool
		reason       string
	}{
		{"ok", "http", false, 200, true, ""},
		{"ok", "https", false, 200, true, ""}, // TLS here, plain HTTP inside
		{"ok", "https", true, 200, true, ""},  // TLS on both sides
		{"ok", "http", false, 404, true, ""},
		{"ok", "http", false, 429, false, wire.ReasonRefused},
		{"early", "http", false, 200, false, wire.ReasonEarly},
		{"few", "http", false, 200, false, wire.ReasonFew},
		{"errors", "http", false, 200, false, wire.ReasonErrors},
		{"crash", "http", false, 200, false, wire.ReasonScanner},
	} {
		t.Run(fmt.Sprint(c.mode, c.scheme, c.upTLS, c.status), func(t *testing.T) {
			var badHost, proto atomic.Int64
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasPrefix(r.Host, "app.test:") {
					badHost.Add(1)
				}
				if r.Header.Get("X-Forwarded-Proto") == "https" {
					proto.Add(1)
				}
				w.WriteHeader(c.status)
			})
			srv := httptest.NewUnstartedServer(h)
			prefix := ""
			if c.upTLS {
				srv.StartTLS()
				prefix = "tls:"
			} else {
				srv.Start()
			}
			defer srv.Close()
			res := scanner(t, c.mode).Run(t.Context(), job(t, c.scheme, prefix+addr(srv)), &Live{})
			if res.Valid != c.valid || res.Reason != c.reason {
				t.Fatalf("got valid=%v reason=%q: %+v", res.Valid, res.Reason, res)
			}
			if badHost.Load() > 0 {
				t.Errorf("%d requests without the real name", badHost.Load())
			}
			if (c.scheme == "https") != (proto.Load() > 0) {
				t.Errorf("X-Forwarded-Proto: %d", proto.Load())
			}
			if !c.valid {
				if len(res.Covered) > 0 {
					t.Error("a round that is not valid says a template ran")
				}
				return
			}
			want := []wire.Finding{{Template: "git-config", Name: "Git Config", Severity: "medium", Path: "/.git/config"}}
			if !slices.Equal(res.Findings, want) {
				t.Errorf("findings %+v", res.Findings)
			}
			if !slices.Equal(res.Covered, []string{"git-config"}) {
				t.Errorf("covered %v", res.Covered)
			}
		})
	}
}

// The brake: the app becomes slow, or stops, and nuclei is gone soon after.
func TestBrake(t *testing.T) {
	for _, c := range []struct {
		reason string
		sick   func(w http.ResponseWriter)
	}{
		{wire.ReasonSlow, func(http.ResponseWriter) { time.Sleep(300 * time.Millisecond) }},
		{wire.ReasonFailing, func(w http.ResponseWriter) { w.WriteHeader(500) }},
	} {
		t.Run(c.reason, func(t *testing.T) {
			var n, last atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				last.Store(time.Now().UnixNano())
				if n.Add(1) > 60 {
					c.sick(w)
				}
			}))
			defer srv.Close()
			res := scanner(t, "endless").Run(t.Context(), job(t, "http", addr(srv)), &Live{})
			if res.Valid || res.Reason != c.reason {
				t.Fatalf("got %+v", res)
			}
			end := time.Now().UnixNano()
			time.Sleep(200 * time.Millisecond)
			if last.Load() > end {
				t.Error("requests after the round ended")
			}
		})
	}
}

func TestStopAndTimeLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	ctx, cancel := context.WithCancelCause(t.Context())
	time.AfterFunc(500*time.Millisecond, func() { cancel(ErrCanceled) })
	if res := scanner(t, "endless").Run(ctx, job(t, "http", addr(srv)), &Live{}); res.Reason != wire.ReasonCanceled {
		t.Errorf("stop: %+v", res)
	}
	j := job(t, "http", addr(srv))
	j.Deadline = time.Now().Add(500 * time.Millisecond)
	if res := scanner(t, "endless").Run(t.Context(), j, &Live{}); res.Reason != wire.ReasonTime {
		t.Errorf("time limit: %+v", res)
	}
}

func TestCheckRoundAndDeadTarget(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	j := job(t, "https", addr(srv))
	j.Kind = wire.KindCheck
	if res := scanner(t, "crash").Run(t.Context(), j, &Live{}); !res.Valid {
		t.Errorf("check: %+v", res)
	}
	srv.Close()
	if res := scanner(t, "ok").Run(t.Context(), j, &Live{}); res.Reason != wire.ReasonDown {
		t.Errorf("dead: %+v", res)
	}
}

// A connection test while a scan holds the port of the same URL: neither is in the other's way.
func TestCheckBesideAScan(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	j := job(t, "https", addr(srv))
	ctx, cancel := context.WithCancelCause(t.Context())
	live, scanned := &Live{}, make(chan wire.Result, 1)
	go func() { scanned <- scanner(t, "endless").Run(ctx, j, live) }()
	for live.requests.Load() == 0 && ctx.Err() == nil {
		time.Sleep(20 * time.Millisecond)
	}
	k := j
	k.Kind = wire.KindCheck
	if res := scanner(t, "crash").Run(t.Context(), k, &Live{}); !res.Valid {
		t.Errorf("check: %+v", res)
	}
	cancel(ErrCanceled)
	if res := <-scanned; res.Reason != wire.ReasonCanceled {
		t.Errorf("scan: %+v", res)
	}
}

// A public https address: its certificate is checked, and its answers are counted too, a firewall's
// 403 among them.
func TestPublicAddress(t *testing.T) {
	for _, c := range []struct {
		name   string
		status int // of everything but the front page
		front  int
		roots  bool
		reason string
	}{{"fine", 404, 200, true, ""}, {"firewall", 403, 200, true, wire.ReasonRefused}, {"firewall from the start", 403, 403, true, wire.ReasonRefused},
		{"busy", 429, 200, true, wire.ReasonRefused}, {"another certificate", 200, 200, false, wire.ReasonDown}} {
		t.Run(c.name, func(t *testing.T) {
			l, err := net.Listen("tcp", "[::1]:0") // the relay takes the same port on 127.0.0.1
			if err != nil {
				t.Skip("no IPv6 here")
			}
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" && r.URL.Path != "" {
					w.WriteHeader(c.status)
				} else {
					w.WriteHeader(c.front)
				}
			}))
			srv.Listener.Close()
			srv.Listener = l
			srv.Config.ErrorLog = log.New(io.Discard, "", 0)
			srv.StartTLS()
			defer srv.Close()
			_, port, _ := net.SplitHostPort(l.Addr().String())
			s := scanner(t, "ok")
			s.look = func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{netip.IPv6Loopback()}, nil }
			if c.roots {
				s.roots = x509.NewCertPool()
				s.roots.AddCert(srv.Certificate())
			}
			j := job(t, "https", "")
			j.Target.URL = "https://example.com:" + port // the name in httptest's certificate
			if res := s.Run(t.Context(), j, &Live{}); res.Reason != c.reason || res.Valid != (c.reason == "") {
				t.Errorf("%+v", res)
			}
		})
	}
}

func TestAddressesRefused(t *testing.T) {
	for ip, want := range map[string][2]bool{ // external, internal
		"8.8.8.8": {true, true}, "10.43.1.2": {false, true}, "192.168.99.12": {false, true}, "100.64.0.1": {false, true},
		"127.0.0.1": {}, "::1": {}, "169.254.169.254": {}, "fe80::1": {}, "0.0.0.0": {}, "::ffff:127.0.0.1": {}, "::ffff:169.254.169.254": {},
		"224.0.0.1": {}, "255.255.255.255": {}, "fd00::1": {false, true}, "2607:f8b0::1": {true, true},
	} {
		a := netip.MustParseAddr(ip)
		if got := [2]bool{usable(a, false), usable(a, true)}; got != want {
			t.Errorf("%s: %v, want %v", ip, got, want)
		}
	}
	s := scanner(t, "ok")
	s.loopback = false
	j := job(t, "http", "127.0.0.1:80")
	if res := s.Run(t.Context(), j, &Live{}); res.Reason != wire.ReasonAddress {
		t.Errorf("loopback: %+v", res)
	}
	// one public answer does not excuse a bad one
	s.look = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("169.254.169.254")}, nil
	}
	j.Target.Address = ""
	if res := s.Run(t.Context(), j, &Live{}); res.Reason != wire.ReasonAddress {
		t.Errorf("mixed answers: %+v", res)
	}
}

// Nothing a person types becomes an option, and what may hurt stays excluded.
func TestArgs(t *testing.T) {
	s := &Scanner{Nuclei: "nuclei", Home: "/t"}
	base := wire.Profile{Rate: 5, Concurrency: 2, TimeoutSeconds: 10, Severities: []string{"high"}}
	r := &relay{https: true, internal: true}
	r.dns, _ = net.ListenPacket("udp", "127.0.0.1:0")
	defer r.dns.Close()
	a, err := s.args(wire.Job{Target: wire.Target{URL: "https://app.test"}, Profile: base}, r, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if arg(a, "-rl") != "5" || arg(a, "-pt") != "http" || !slices.Contains(a, "-ni") || !slices.Contains(a, "-fhr") {
		t.Errorf("args %v", a)
	}
	for _, tag := range wire.AlwaysExcluded {
		if !slices.Contains(strings.Split(arg(a, "-etags"), ","), tag) {
			t.Errorf("%s is not excluded", tag)
		}
	}
	for _, f := range []string{"-code", "-headless", "-dast", "-fuzz", "-itags"} {
		if slices.Contains(a, f) {
			t.Errorf("%s is on", f)
		}
	}
	for _, p := range []wire.Profile{
		{Rate: 5, Concurrency: 2, TimeoutSeconds: 10, Severities: []string{"high,-code"}},
		{Rate: 5, Concurrency: 2, TimeoutSeconds: 10, Severities: []string{"high"}, ExcludeTags: []string{"-code"}},
		{Rate: 5, Concurrency: 2, TimeoutSeconds: 10, Severities: []string{"high"}, ExcludeTemplates: []string{"a b"}},
		{Rate: 0, Concurrency: 2, TimeoutSeconds: 10, Severities: []string{"high"}},
		{Rate: 5, Concurrency: 2, TimeoutSeconds: 10},
	} {
		if _, err := s.args(wire.Job{Profile: p}, r, t.TempDir()); err == nil {
			t.Errorf("accepted %+v", p)
		}
	}
}

func TestPathOf(t *testing.T) {
	for in, want := range map[string]string{"https://a.test/x?token=1": "/x", "https://a.test": "/", "a.test:443": "/", "https://u:p@a.test/y#z": "/y"} {
		if got := pathOf(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

func FuzzDNSAnswer(f *testing.F) {
	r := &relay{host: "app.test"}
	f.Add([]byte("\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03app\x04test\x00\x00\x01\x00\x01"))
	f.Fuzz(func(_ *testing.T, b []byte) { r.answer(b) })
}

// TestRealNuclei runs the real program against throwaway targets: tools/smoke.sh sets it up.
func TestRealNuclei(t *testing.T) {
	spec := os.Getenv("SMOKE") // url|address|valid or a reason|template that must be found
	if spec == "" {
		t.Skip("tools/smoke.sh runs it")
	}
	s := &Scanner{Nuclei: "nuclei", Home: "/opt/nuclei", ProbeEvery: time.Second}
	if err := s.Versions(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(strings.TrimSpace(spec), "\n") {
		f := strings.Split(l, "|")
		j := wire.Job{ID: 1, Kind: wire.KindScan, Deadline: time.Now().Add(5 * time.Minute), Target: wire.Target{URL: f[0], Address: f[1]},
			Profile: wire.Profile{Rate: 150, Concurrency: 5, TimeoutSeconds: 10, Retries: 1, Severities: wire.Severities},
			Brake:   wire.Brake{SlowFactor: 10, SlowFloor: 3000, Strikes: 3}, OpenTemplates: []string{f[3], "CVE-0000-0000"}}
		res := s.Run(t.Context(), j, &Live{})
		ids := []string{}
		for _, x := range res.Findings {
			ids = append(ids, x.Template)
		}
		t.Logf("%s: valid=%v reason=%q %ds templates=%d requests=%d/%d errors=%d base=%dms peak=%dms found=%v covered=%v nuclei=%s templates=%s",
			f[0], res.Valid, res.Reason, res.Seconds, res.Templates, res.Requests, res.Planned, res.Errors, res.Baseline, res.Peak, ids, res.Covered, res.NucleiVersion, res.TemplatesVersion)
		if f[2] != "valid" {
			if res.Valid || res.Reason != f[2] {
				t.Errorf("%s: want %s", f[0], f[2])
			}
			continue
		}
		if f[3] == "" { // only that it goes to the end
			if !res.Valid {
				t.Errorf("%s: want a valid round", f[0])
			}
			continue
		}
		if !res.Valid || !slices.Contains(ids, f[3]) || !slices.Equal(res.Covered, []string{f[3]}) {
			t.Errorf("%s: want a valid round that finds %s", f[0], f[3])
		}
	}
}
