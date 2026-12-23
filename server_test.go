package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitlab.gutocarvalho.net/open/vigia/valida/internal/relnotes"
)

// pages are the paths every page test walks: public, sign-in, the API page, an API error.
var publicPaths = []string{"/", "/release-notes", "/release-notes.json", "/healthz", "/assets/style.css", "/nope", "/login", "/api-docs", "/api/v1/nope"}

// signedIn are the pages behind sign-in.
var signedIn = []string{"/", "/targets", "/targets/new", "/rounds", "/findings", "/profiles", "/profiles/new", "/profiles/light", "/account", "/api-docs"}

// Every response carries the security headers, errors, assets, sign-in and the API included.
func TestSecurityHeadersEverywhere(t *testing.T) {
	f := newFixture(t, noTOTP, "admin")
	check := func(c *http.Client, path string) {
		res, _ := f.get(c, path)
		h := res.Header
		if h.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: no nosniff", path)
		}
		csp := h.Get("Content-Security-Policy")
		if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe-inline") {
			t.Errorf("%s: weak CSP %q", path, csp)
		}
		if h.Get("Referrer-Policy") != "no-referrer" {
			t.Errorf("%s: no Referrer-Policy", path)
		}
	}
	for _, p := range publicPaths {
		check(f.anon, p)
	}
	for _, p := range signedIn {
		check(f.client, p)
		if res, _ := f.get(f.client, p); res.StatusCode != 200 {
			t.Errorf("%s signed in: %d", p, res.StatusCode)
		}
	}
}

// The Ubuntu fonts synced from open/base/ui are served by the app and allowed by the CSP.
func TestFontsServed(t *testing.T) {
	f := newFixture(t, "", "")
	res, body := f.get(f.anon, "/assets/fonts/ubuntu-latin-400-normal.woff2")
	if res.StatusCode != 200 || len(body) == 0 {
		t.Fatalf("font: %d, %d bytes", res.StatusCode, len(body))
	}
	if ct := res.Header.Get("Content-Type"); ct != "font/woff2" {
		t.Errorf("font Content-Type %q", ct)
	}
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "font-src 'self'") {
		t.Errorf("CSP without font-src 'self' blocks the fonts: %q", csp)
	}
}

// The strict CSP only works if no page has inline scripts, styles or event handlers.
func TestPagesHaveNothingInline(t *testing.T) {
	f := newFixture(t, noTOTP, "admin")
	check := func(c *http.Client, path string) {
		_, body := f.get(c, path)
		for _, bad := range []string{"<script>", "<style", " style=", " onclick=", " onload="} {
			if strings.Contains(body, bad) {
				t.Errorf("%s has inline %q, which the CSP blocks", path, bad)
			}
		}
	}
	for _, p := range []string{"/", "/release-notes", "/nope", "/login", "/api-docs"} {
		check(f.anon, p)
	}
	for _, p := range signedIn {
		check(f.client, p)
	}
}

func TestPages(t *testing.T) {
	f := newFixture(t, "", "")
	if res, body := f.get(f.anon, "/"); res.StatusCode != 200 || !strings.Contains(body, `href="/release-notes"`) || !strings.Contains(body, `href="/api-docs"`) {
		t.Fatalf("/: %d", res.StatusCode)
	}
	if res, body := f.get(f.anon, "/healthz"); res.StatusCode != 200 || strings.TrimSpace(body) != "ok" {
		t.Fatalf("/healthz: %d %q", res.StatusCode, body)
	}
	if res, body := f.get(f.anon, "/robots.txt"); res.StatusCode != 200 || !strings.Contains(body, "Disallow: /") {
		t.Fatalf("/robots.txt: %d", res.StatusCode)
	}
	if res, body := f.get(f.anon, "/no/such/page"); res.StatusCode != 404 || !strings.Contains(body, "Page not found") {
		t.Fatalf("404 page: %d", res.StatusCode)
	}
	// behind sign-in: signed out, the pages send to /login
	for _, p := range []string{"/targets", "/rounds", "/findings", "/profiles"} {
		if res, _ := f.get(f.anon, p); res.StatusCode != http.StatusSeeOther && res.StatusCode != http.StatusFound {
			t.Errorf("%s signed out: %d", p, res.StatusCode)
		}
	}
}

func TestReleaseNotes(t *testing.T) {
	f := newFixture(t, "", "")
	if res, body := f.get(f.anon, "/release-notes"); res.StatusCode != 200 || !strings.Contains(body, `id="v`+releases[0].Version+`"`) {
		t.Fatalf("/release-notes: %d", res.StatusCode)
	}
	if res, body := f.get(f.anon, "/release-notes.json"); res.StatusCode != 200 || !strings.Contains(body, `"app": "`+appName+`"`) {
		t.Fatalf("/release-notes.json: %d %s", res.StatusCode, body)
	}
}

// Every VERSION needs its CHANGELOG.md entry: the release notes page is built from it.
func TestChangelogHasVersion(t *testing.T) {
	if err := relnotes.Check(changelog, versionFile); err != nil {
		t.Fatal(err)
	}
}

func TestLanguage(t *testing.T) {
	f := newFixture(t, "", "")
	if _, body := f.get(f.anon, "/", "Accept-Language", "pt-BR,pt;q=0.9"); !strings.Contains(body, `lang="pt"`) || !strings.Contains(body, "Novidades") {
		t.Fatal("Accept-Language pt-BR did not give Portuguese")
	}
	if _, body := f.get(f.anon, "/", "Accept-Language", "de"); !strings.Contains(body, `lang="en"`) {
		t.Fatal("unknown language did not fall back to the file's lang")
	}
	res, body := f.get(f.anon, "/?lang=pt", "Accept-Language", "en")
	if !strings.Contains(body, `lang="pt"`) {
		t.Fatal("?lang=pt ignored")
	}
	var cookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == langCookie {
			cookie = c
		}
	}
	if cookie == nil || cookie.Value != "pt" || !cookie.HttpOnly || !cookie.Secure {
		t.Fatalf("language cookie: %+v", cookie)
	}
	if _, body := f.get(f.anon, "/", "Cookie", langCookie+"=pt", "Accept-Language", "en"); !strings.Contains(body, `lang="pt"`) {
		t.Fatal("cookie ignored")
	}
}

func TestTextsInBothLanguages(t *testing.T) {
	for key := range translations["en"] {
		if translations["pt"][key] == "" {
			t.Errorf("%q missing in pt", key)
		}
	}
	for key := range translations["pt"] {
		if translations["en"][key] == "" {
			t.Errorf("%q missing in en", key)
		}
	}
}

// A panic costs one request a 500 and never shows its text.
func TestPanicIsContained(t *testing.T) {
	h := recoverPanics(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("secret detail") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 500 || strings.Contains(rec.Body.String(), "secret") {
		t.Fatalf("panic: %d %q", rec.Code, rec.Body.String())
	}
}

// The container healthcheck must follow VALIDA_LISTEN, whatever form it takes.
func TestHealthURL(t *testing.T) {
	for listen, want := range map[string]string{
		":8080":          "http://127.0.0.1:8080/healthz",
		"0.0.0.0:9000":   "http://127.0.0.1:9000/healthz",
		"[::]:9000":      "http://127.0.0.1:9000/healthz",
		"127.0.0.1:7000": "http://127.0.0.1:7000/healthz",
		"[::1]:7000":     "http://[::1]:7000/healthz",
	} {
		got, err := healthURL(listen)
		if err != nil || got != want {
			t.Errorf("healthURL(%q) = %q, %v; want %q", listen, got, err, want)
		}
	}
	if _, err := healthURL("8080"); err == nil {
		t.Error("a bare port without ':' must be rejected")
	}
}

// TestFamily: the look follows the file's family (VISUAL.md): the accent and the "part of" link.
func TestFamily(t *testing.T) {
	for fam, link := range map[string]string{"bolha": "https://bolha.io", "gcn": "https://gutocarvalho.net"} {
		f := newFixture(t, "family: "+fam+"\n", "")
		_, body := f.get(f.anon, "/")
		for _, want := range []string{`data-family="` + fam + `"`, `href="` + link + `"`, `class="bubble"`, `class="kicker"`, "<em>"} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: page lacks %q", fam, want)
			}
		}
	}
	if _, err := parseConfig([]byte("family: blue\n")); err == nil {
		t.Error("family: blue should fail")
	}
}

// TestLogoutEndsTheSession: after sign-out a copy of the session cookie no longer opens a page,
// and the ended session is kept in <data dir>/sessions.json, so it stays ended after a restart
// (goweb decision 0015).
func TestLogoutEndsTheSession(t *testing.T) {
	f := newFixture(t, "", "viewer")
	copied := f.client.Jar.Cookies(mustURL(t, f.ts.URL))
	if res, _ := f.get(f.client, "/targets"); res.StatusCode != 200 {
		t.Fatalf("before sign-out: %d", res.StatusCode)
	}
	f.post(f.client, "/logout", nil)
	req, _ := http.NewRequest("GET", f.ts.URL+"/targets", nil)
	for _, c := range copied {
		req.AddCookie(c)
	}
	if res, _ := f.do(f.anon, req); res.StatusCode == 200 {
		t.Fatal("a copied cookie survived sign-out")
	}
	if f.s.auth == nil || !fileExists(filepath.Join(f.dir, "sessions.json")) {
		t.Fatal("no sessions.json in the data directory")
	}
}

func mustURL(t *testing.T, s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }
