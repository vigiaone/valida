package main

import (
	"strings"
	"testing"
)

// saysWhereToReport: the link in the header and the block above the footer, once each, for this app.
func saysWhereToReport(t *testing.T, where, body string) {
	t.Helper()
	link := `href="https://relata.gutocarvalho.net/new/valida?lang=`
	if strings.Count(body, "report-top") != 1 || strings.Count(body, `<section class="report"`) != 1 || strings.Count(body, link) != 2 || strings.Count(body, `target="_blank" rel="noopener noreferrer"`) < 3 {
		t.Errorf("%s: link %d, block %d", where, strings.Count(body, "report-top"), strings.Count(body, `<section class="report"`))
	}
}

// Every page says where to report a problem: signed out, signed in, on goweb's own pages and where nothing was found.
func TestReportLinks(t *testing.T) {
	f := newFixture(t, "", "editor")
	for _, p := range []string{"/login", "/release-notes"} {
		_, body := f.get(f.anon, p)
		saysWhereToReport(t, "signed out "+p, body)
	}
	for _, p := range []string{"/", "/api-docs", "/release-notes", "/account", "/nope"} {
		r, body := f.get(f.client, p)
		if r.Request.URL.Path != p || p != "/account" && !strings.Contains(body, `<nav class="mods"`) {
			t.Fatalf("%s: not the page of somebody signed in, but %s", p, r.Request.URL)
		}
		saysWhereToReport(t, p, body)
	}
	off := newFixture(t, "feedback: {show: false}\n", "editor")
	if _, body := off.get(off.client, "/"); strings.Contains(body, "report-top") || strings.Contains(body, `class="report"`) {
		t.Error("turned off, and still there")
	}
}
