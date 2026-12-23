package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
)

// panel starts one replica the way serve does, with its own connections; closeAuth cuts it from
// the sign-in database.
func panel(t *testing.T) (f *fixture, closeAuth func()) {
	t.Helper()
	e, err := loadEnv()
	if err != nil {
		t.Fatal(err)
	}
	st, err := openStore(e.db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	_, cfg, err := openConfig(e.config, nil)
	if err != nil {
		t.Fatal(err)
	}
	ac, err := authConfig(cfg, e.dataDir)
	if err != nil {
		t.Fatal(err)
	}
	tokens := apiTokens(e.dataDir, cfg)
	closeAuth, err = signInDB(e, &ac, tokens)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(closeAuth)
	t.Cleanup(tokens.Wait)
	tmpl, err := parseTemplates()
	if err != nil {
		t.Fatal(err)
	}
	s, err := newServer(e, cfg, ac, tokens, st, tmpl)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(s.routes())
	t.Cleanup(ts.Close)
	return &fixture{ts: ts, s: s, st: st, dir: e.dataDir, client: ts.Client(),
		anon: &http.Client{Transport: ts.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, closeAuth
}

// TestReplicas: with VALIDA_AUTH_DB two panels answer as one, the command line included, and what
// the data directory held is there. This is what lets the app run more than one replica.
func TestReplicas(t *testing.T) {
	setSecrets(t)
	dir := t.TempDir()
	conf := filepath.Join(dir, appName+".yaml")
	if err := os.WriteFile(conf, []byte("base_url: https://x.example\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envPrefix+"_CONFIG", conf)
	t.Setenv(envPrefix+"_DATA_DIR", dir)
	t.Setenv(envPrefix+"_DB", testDB(t, dir))
	cli := func(stdin string, args ...string) string {
		t.Helper()
		var out bytes.Buffer
		if err := runCLI(args[0], args[1:], strings.NewReader(stdin), &out); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return strings.TrimSpace(out.String())
	}
	// made while everything was in files
	cli(testPassword+"\n", "user", "add", "ana", "editor", "--password-stdin")
	old := cli("", "token", "add", "old", "--days", "1")

	authDir := t.TempDir()
	t.Setenv(envPrefix+"_AUTH_DB", testDB(t, authDir))
	a, _ := panel(t)
	b, cutB := panel(t)
	jar, _ := cookiejar.New(nil) // cookies don't look at the port: one browser, two replicas
	a.client.Jar, b.client.Jar = jar, jar
	signIn := func(f *fixture) {
		t.Helper()
		if res := f.post(f.client, "/login", url.Values{"name": {"ana"}, "password": {testPassword}, "next": {"/"}}); res.StatusCode != 200 {
			t.Fatalf("sign-in: %d", res.StatusCode)
		}
	}
	in := func(f *fixture) bool {
		t.Helper()
		res, _ := f.get(f.client, "/account")
		return res.StatusCode == 200 && res.Request.URL.Path == "/account"
	}
	signIn(a)
	if !in(a) || !in(b) {
		t.Fatal("signed in at one replica, unknown at the other")
	}
	b.post(b.client, "/logout", nil)
	if in(a) || in(b) {
		t.Fatal("signed out at one replica, still in")
	}
	// tokens: the old file's, and one made on the command line now
	fresh := cli("", "token", "add", "new", "--days", "1")
	for i, f := range []*fixture{a, b} {
		for _, tok := range []string{old, fresh} {
			if res, _ := f.api("GET", "/api/v1/health", tok, ""); res.StatusCode != 200 {
				t.Fatalf("replica %d: a token answers %d", i, res.StatusCode)
			}
		}
		if res, _ := f.get(f.anon, "/readyz"); res.StatusCode != 200 {
			t.Fatalf("readyz: %d", res.StatusCode)
		}
	}
	// the command line disables the account under the open session
	signIn(b)
	cli("", "user", "disable", "ana")
	if in(a) || in(b) {
		t.Fatal("a disabled account is still in")
	}
	// nothing went to the files any more
	if accs, err := (&auth.FileStore{Path: filepath.Join(dir, "users.json")}).List(); err != nil || len(accs) != 1 || accs[0].Disabled {
		t.Fatalf("the old file changed: %+v %v", accs, err)
	}
	// a replica that lost the sign-in database takes no requests; the other goes on
	cutB()
	time.Sleep(1100 * time.Millisecond) // /readyz repeats its answer for a second
	for f, want := range map[*fixture]int{a: 200, b: 503} {
		if res, _ := f.get(f.anon, "/readyz"); res.StatusCode != want {
			t.Fatalf("readyz: %d, want %d", res.StatusCode, want)
		}
	}
}

// The worker refuses the panel's sign-in database.
func TestWorkerRefusesAuthDB(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(envPrefix+"_DB", filepath.Join(dir, "x.db"))
	t.Setenv(envPrefix+"_AUTH_DB", filepath.Join(dir, "auth.db"))
	var out bytes.Buffer
	if code := runWorker([]string{"--once"}, io.Writer(&out)); code != 2 || !strings.Contains(out.String(), "_AUTH_DB") {
		t.Fatalf("%d %q", code, out.String())
	}
}
