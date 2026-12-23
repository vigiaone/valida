package main

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"gitlab.gutocarvalho.net/open/base/goweb/pgkit/pgtest"
)

// testDB is the database of a test: a SQLite file in dir, or with GOWEB_TEST_BACKEND=postgres a
// throwaway PostgreSQL database (GOWEB_TEST_POSTGRES), so the same tests run on both (CI runs
// both).
func testDB(t *testing.T, dir string) string {
	t.Helper()
	if os.Getenv(pgtest.BackendEnv) != "postgres" {
		return filepath.Join(dir, "test.db")
	}
	if os.Getenv(pgtest.Env) == "" {
		t.Fatalf("%s=postgres needs %s", pgtest.BackendEnv, pgtest.Env)
	}
	return pgtest.DSN(t)
}

const testPassword = "a good long password"

// fixture is the real server (routes, templates, sign-in, database) on a local TLS listener,
// with a client signed in at a level and one signed out.
type fixture struct {
	ts     *httptest.Server
	s      *server
	st     *store
	dir    string
	client *http.Client // signed in as ana
	anon   *http.Client // nobody; redirects not followed
}

// setSecrets sets the two secrets the web needs, as the environment would.
func setSecrets(t *testing.T) {
	t.Setenv(envPrefix+"_SECRET", strings.Repeat("s", 32))
	t.Setenv(envPrefix+"_AUTH_KEY", strings.Repeat("k", 32))
}

// newFixture starts the server with the config file body yml ("" = defaults) and, when level
// is not "", a local account ana at that level, signed in.
func newFixture(t *testing.T, yml, level string) *fixture {
	t.Helper()
	setSecrets(t)
	dir := t.TempDir()
	st, err := openStore(testDB(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg, err := parseConfig([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://valida.example"
	}
	ac, err := authConfig(cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	e := envConfig{listen: ":0", dataDir: dir}
	if level != "" {
		l, ok := localProvider(ac)
		if !ok {
			t.Fatal("no local provider")
		}
		l.Tokens = apiTokens(dir, cfg)
		if err := l.CLI().Run([]string{"add", "ana", level, "--password-stdin"}, strings.NewReader(testPassword+"\n"), io.Discard); err != nil {
			t.Fatal(err)
		}
	}
	tmpl, err := parseTemplates()
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	ac.BaseURL = ts.URL
	s, err := newServer(e, cfg, ac, apiTokens(dir, cfg), st, tmpl)
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = s.routes()
	f := &fixture{ts: ts, s: s, st: st, dir: dir}
	jar, _ := cookiejar.New(nil)
	f.client = ts.Client()
	f.client.Jar = jar
	f.anon = &http.Client{Transport: ts.Client().Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if level != "" {
		res := f.post(f.client, "/login", url.Values{"name": {"ana"}, "password": {testPassword}, "next": {"/"}})
		if res.StatusCode != 200 {
			t.Fatalf("sign-in: %d", res.StatusCode)
		}
	}
	return f
}

func (f *fixture) do(c *http.Client, req *http.Request) (*http.Response, string) {
	res, err := c.Do(req)
	if err != nil {
		panic(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

// get fetches path with c; header pairs follow.
func (f *fixture) get(c *http.Client, path string, header ...string) (*http.Response, string) {
	req, _ := http.NewRequest("GET", f.ts.URL+path, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	return f.do(c, req)
}

// post sends a form from the app's own pages (Sec-Fetch-Site: same-origin passes the CSRF check).
func (f *fixture) post(c *http.Client, path string, form url.Values) *http.Response {
	req, _ := http.NewRequest("POST", f.ts.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, _ := f.do(c, req)
	return res
}

// api calls the API with a Bearer token ("" = none) and a JSON body ("" = none).
func (f *fixture) api(method, path, token, body string) (*http.Response, string) {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, _ := http.NewRequest(method, f.ts.URL+path, rd)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return f.do(f.anon, req)
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
