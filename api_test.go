package main

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/api"
	"gitlab.gutocarvalho.net/open/base/goweb/apidocs"
)

// The OpenAPI document and the routes change together.
func TestAPISpec(t *testing.T) {
	f := newFixture(t, "", "")
	r := f.s.apiRoutes(http.NewServeMux())
	if d := api.CheckSpec(openapiDoc, r.Routes()); len(d) > 0 {
		t.Fatal(strings.Join(d, "\n"))
	}
	if res, body := f.get(f.anon, "/api/v1/openapi.json"); res.StatusCode != 200 || !strings.Contains(body, `"openapi"`) {
		t.Fatalf("openapi.json: %d", res.StatusCode)
	}
}

// token makes a command-line token with the given scopes.
func (f *fixture) token(t *testing.T, scopes ...string) string {
	t.Helper()
	tok, _, err := f.s.tokens.CreateScoped("script", "test", time.Hour, scopes)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// TestAPIDocsPage: the API page shows the documentation to everyone; signed in, a person makes
// a read token there that reads the API and never writes (goweb decision 0014).
func TestAPIDocsPage(t *testing.T) {
	f := newFixture(t, "", "editor")
	res, body := f.get(f.anon, "/api-docs")
	if res.StatusCode != 200 || strings.Contains(body, "<form method") {
		t.Fatalf("signed out: %d", res.StatusCode)
	}
	d, err := api.ReadDocs(openapiDoc)
	if err != nil {
		t.Fatal(err)
	}
	for _, o := range d.Operations {
		if !strings.Contains(body, string(apidocs.Path(o.Path))) {
			t.Errorf("the page misses %s %s", o.Method, o.Path)
		}
	}
	for _, scope := range []string{scopeTargets, scopeScan} {
		if !strings.Contains(body, `<span class="scope w">`+scope+`</span>`) {
			t.Errorf("the write routes show their scope: %s", scope)
		}
	}
	req, _ := http.NewRequest("POST", f.ts.URL+"/api-docs", strings.NewReader(url.Values{"action": {"create"}, "name": {"script"}, "days": {"7"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, body = f.do(f.client, req)
	tok := regexp.MustCompile(appName + `_[0-9a-f]{16}_[A-Za-z0-9_-]+`).FindString(body)
	if tok == "" || res.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("no token, or cacheable: %d %q", res.StatusCode, res.Header.Get("Cache-Control"))
	}
	if res, _ := f.api("GET", "/api/v1/targets", tok, ""); res.StatusCode != 200 {
		t.Fatalf("the web token reads: %d", res.StatusCode)
	}
	if res, _ := f.api("POST", "/api/v1/targets/x/rounds", tok, `{}`); res.StatusCode != 403 {
		t.Fatalf("the web token wrote: %d", res.StatusCode)
	}
	toks, _ := f.s.tokens.List()
	if len(toks) != 1 || toks[0].Owner != "local:ana" || toks[0].Expires.IsZero() {
		t.Fatalf("owned and ending: %+v", toks)
	}
}
