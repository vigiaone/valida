package main

import (
	"errors"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/vigia/valida/internal/wire"
)

// The pages: viewers read; editors run, stop, pause and accept; administrators say what is
// scanned and how hard.

const perPage = 50

type pager struct {
	Prev, Next string // query strings; "" = none
}

func newPager(q url.Values, offset, total int) pager {
	at := func(o int) string {
		c := url.Values{}
		for k, v := range q {
			if k != "offset" && k != "done" {
				c[k] = v
			}
		}
		if o > 0 {
			c.Set("offset", strconv.Itoa(o))
		}
		return "?" + c.Encode()
	}
	var p pager
	if offset > 0 {
		p.Prev = at(max(0, offset-perPage))
	}
	if offset+perPage < total {
		p.Next = at(offset + perPage)
	}
	return p
}

func offsetOf(q url.Values) int {
	n, err := strconv.Atoi(q.Get("offset"))
	if err != nil || n < 0 || n > 1_000_000 {
		return 0
	}
	return n
}

// doneKeys are the messages a page shows after a button (?done=).
var doneKeys = []string{"run_queued", "check_queued", "already", "stopped", "stopping", "saved", "deleted", "paused", "resumed", "accepted", "unaccepted", "in_use", "busy", "outside"}

func done(q url.Values) string {
	if k := q.Get("done"); slices.Contains(doneKeys, k) {
		return "done_" + k
	}
	return ""
}

func pathID(r *http.Request) int64 {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	return id // 0 is found nowhere
}

// failOr404 answers an error; a missing thing is a 404.
func (s *server) failOr404(w http.ResponseWriter, r *http.Request, what string, err error) {
	if errors.Is(err, errNotFound) {
		s.renderError(w, r, http.StatusNotFound)
		return
	}
	s.fail(w, r, what, err)
}

func (s *server) actor(r *http.Request) string {
	u, _ := s.auth.User(r)
	return u.Key()
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	if u, ok := s.auth.User(r); !ok || u.Level < auth.Viewer {
		s.render(w, http.StatusOK, "index.html", p)
		return
	}
	d, err := s.dashboard(r.Context())
	if err != nil {
		s.fail(w, r, "dashboard", err)
		return
	}
	d.Stopped = done(r.URL.Query())
	p.Nav, p.Data = "summary", d
	p.Refresh = len(d.Waiting) > 0
	s.render(w, http.StatusOK, "dashboard.html", p)
}

type targetsData struct {
	Targets []targetView
	Done    string
}

func (s *server) handleTargets(w http.ResponseWriter, r *http.Request) {
	vs, err := s.targetViews(r.Context())
	if err != nil {
		s.fail(w, r, "targets", err)
		return
	}
	p := s.newPage(w, r)
	p.Nav, p.Data = "targets", targetsData{vs, done(r.URL.Query())}
	s.render(w, http.StatusOK, "targets.html", p)
}

type targetData struct {
	V        targetView
	Rounds   []round
	Findings []finding
	Check    round // the last connection test
	Waiting  *round
	Outside  bool // now is outside the hours for scans
	Window   string
	Done     string
}

func (s *server) handleTarget(w http.ResponseWriter, r *http.Request) {
	ctx, now := r.Context(), s.now()
	v, err := s.targetView(ctx, pathID(r))
	if err != nil {
		s.failOr404(w, r, "target", err)
		return
	}
	l := s.settings()
	d := targetData{V: v, Outside: !l.window.open(now.In(l.loc)), Window: l.window.String(), Done: done(r.URL.Query())}
	if d.Rounds, _, err = s.st.rounds(ctx, v.ID, 12, 0); err != nil {
		s.fail(w, r, "rounds", err)
		return
	}
	if d.Findings, _, err = s.st.findings(ctx, findingFilter{State: findingOpen, TargetID: v.ID}, now, 20, 0); err != nil {
		s.fail(w, r, "findings", err)
		return
	}
	if d.Check, err = s.st.lastCheck(ctx, v.ID); err != nil && !errors.Is(err, errNotFound) {
		s.fail(w, r, "check", err)
		return
	}
	for i := range d.Rounds {
		if d.Rounds[i].Status != statusDone {
			d.Waiting = &d.Rounds[i]
		}
	}
	p := s.newPage(w, r)
	p.Nav, p.Data = "targets", d
	p.Refresh = d.Waiting != nil || (d.Check.ID != 0 && d.Check.Status != statusDone)
	s.render(w, http.StatusOK, "target.html", p)
}

type targetForm struct {
	T        target
	Bad      fieldErrors
	Profiles []profile
	Window   string
	Domains  []string
	Internal []string
	Week     []time.Weekday
}

// Has says whether the form's weekday is ticked.
func (f targetForm) Has(d time.Weekday) bool { return slices.Contains(f.T.Days, d) }

func (s *server) renderTargetForm(w http.ResponseWriter, r *http.Request, status int, t target, bad fieldErrors) {
	ps, err := s.st.profiles(r.Context())
	if err != nil {
		s.fail(w, r, "profiles", err)
		return
	}
	l := s.settings()
	p := s.newPage(w, r)
	p.Nav, p.Data = "targets", targetForm{T: t, Bad: bad, Profiles: ps, Window: l.window.String(), Domains: l.domains, Internal: l.internal, Week: []time.Weekday{1, 2, 3, 4, 5, 6, 0}}
	s.render(w, status, "target_form.html", p)
}

func (s *server) handleTargetNew(w http.ResponseWriter, r *http.Request) {
	w0 := s.settings().window.from + 30
	s.renderTargetForm(w, r, http.StatusOK, target{Enabled: true, Profile: seeds[0].Name, At: clockText(w0 % (24 * 60))}, nil)
}

func (s *server) handleTargetEdit(w http.ResponseWriter, r *http.Request) {
	t, err := s.st.target(r.Context(), pathID(r))
	if err != nil {
		s.failOr404(w, r, "target", err)
		return
	}
	s.renderTargetForm(w, r, http.StatusOK, t, nil)
}

// handleTargetSave adds a target (no id in the path) or changes one.
func (s *server) handleTargetSave(w http.ResponseWriter, r *http.Request) {
	t := target{Name: r.PostFormValue("name"), URL: r.PostFormValue("url"), Address: r.PostFormValue("address"), Enabled: r.PostFormValue("enabled") == "1",
		At: r.PostFormValue("at"), Profile: r.PostFormValue("profile")}
	if r.PathValue("id") != "" {
		old, err := s.st.target(r.Context(), pathID(r))
		if err != nil {
			s.failOr404(w, r, "target", err)
			return
		}
		t.ID = old.ID
	}
	t, bad, err := s.checkedTarget(r.Context(), t, r.PostForm["days"])
	if err == nil && len(bad) == 0 {
		t, err = s.st.saveTarget(r.Context(), t, s.actor(r), s.now())
	}
	switch {
	case errors.Is(err, errTaken):
		s.renderTargetForm(w, r, http.StatusConflict, t, fieldErrors{"name": "taken"})
	case err != nil:
		s.failOr404(w, r, "save target", err)
	case len(bad) > 0:
		s.renderTargetForm(w, r, http.StatusUnprocessableEntity, t, bad)
	default:
		log.Printf("target %s saved by %q", t.Name, s.actor(r))
		http.Redirect(w, r, targetURL(t.ID, "saved"), http.StatusSeeOther)
	}
}

func targetURL(id int64, done string) string {
	return "/targets/" + strconv.FormatInt(id, 10) + "?done=" + done
}

func (s *server) handleTargetDelete(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	switch err := s.st.deleteTarget(r.Context(), id); {
	case errors.Is(err, errBusy):
		http.Redirect(w, r, targetURL(id, "busy"), http.StatusSeeOther) // #nosec G710 -- our own path, a number in it
	case err != nil:
		s.failOr404(w, r, "delete target", err)
	default:
		log.Printf("target %d deleted by %q", id, s.actor(r))
		http.Redirect(w, r, "/targets?done=deleted", http.StatusSeeOther)
	}
}

// handleTargetPause switches a target off or on; the schedule stays as it was.
func (s *server) handleTargetPause(w http.ResponseWriter, r *http.Request) {
	t, err := s.st.target(r.Context(), pathID(r))
	if err != nil {
		s.failOr404(w, r, "target", err)
		return
	}
	t.Enabled = r.PostFormValue("enabled") == "1"
	if _, err := s.st.saveTarget(r.Context(), t, s.actor(r), s.now()); err != nil {
		s.failOr404(w, r, "pause", err)
		return
	}
	key := "paused"
	if t.Enabled {
		key = "resumed"
	}
	http.Redirect(w, r, targetURL(t.ID, key), http.StatusSeeOther)
}

func (s *server) handleTargetRun(w http.ResponseWriter, r *http.Request) {
	t, err := s.st.target(r.Context(), pathID(r))
	if err != nil {
		s.failOr404(w, r, "target", err)
		return
	}
	_, err = s.runNow(r.Context(), t, s.actor(r), r.PostFormValue("outside") == "1")
	s.afterAsk(w, r, t.ID, "run_queued", err)
}

func (s *server) handleTargetCheck(w http.ResponseWriter, r *http.Request) {
	t, err := s.st.target(r.Context(), pathID(r))
	if err != nil {
		s.failOr404(w, r, "target", err)
		return
	}
	_, err = s.st.ask(r.Context(), t, wire.KindCheck, s.actor(r), s.now())
	s.afterAsk(w, r, t.ID, "check_queued", err)
}

func (s *server) afterAsk(w http.ResponseWriter, r *http.Request, id int64, key string, err error) {
	switch {
	case errors.Is(err, errBusy):
		key = "already"
	case errors.Is(err, errOutside):
		key = "outside"
	case err != nil:
		s.fail(w, r, "ask", err)
		return
	}
	http.Redirect(w, r, targetURL(id, key), http.StatusSeeOther)
}

type roundsData struct {
	Rounds []round
	Total  int
	Pager  pager
}

func (s *server) handleRounds(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	d, offset, err := roundsData{}, offsetOf(q), error(nil)
	if d.Rounds, d.Total, err = s.st.rounds(r.Context(), 0, perPage, offset); err != nil {
		s.fail(w, r, "rounds", err)
		return
	}
	d.Pager = newPager(q, offset, d.Total)
	p := s.newPage(w, r)
	p.Nav, p.Data = "rounds", d
	s.render(w, http.StatusOK, "rounds.html", p)
}

type roundData struct {
	R        round
	New      []finding
	Done     string
	Stopping bool
}

func (s *server) handleRound(w http.ResponseWriter, r *http.Request) {
	rd, err := s.st.round(r.Context(), pathID(r))
	if err != nil {
		s.failOr404(w, r, "round", err)
		return
	}
	d := roundData{R: rd, Done: done(r.URL.Query()), Stopping: rd.Status == statusRunning && rd.CancelBy != ""}
	if rd.New > 0 {
		if d.New, _, err = s.st.findings(r.Context(), findingFilter{State: "all", Round: rd.ID}, s.now(), 200, 0); err != nil {
			s.fail(w, r, "findings", err)
			return
		}
	}
	p := s.newPage(w, r)
	p.Nav, p.Data, p.Refresh = "rounds", d, rd.Status != statusDone
	s.render(w, http.StatusOK, "round.html", p)
}

func (s *server) handleRoundStop(w http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	if err := s.st.stop(r.Context(), id, s.actor(r), s.now()); err != nil && !errors.Is(err, errNotFound) { // ended meanwhile: the page says how
		s.fail(w, r, "stop", err)
		return
	}
	http.Redirect(w, r, "/rounds/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

type findingsData struct {
	Findings   []finding
	Total      int
	Filter     findingFilter
	Targets    []target
	Severities []string
	States     []string
	Pager      pager
	Done       string
	Back       string
	Now        time.Time
}

func (s *server) handleFindings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	d := findingsData{Severities: wire.Severities, States: findingStates, Done: done(q), Now: s.now(), Filter: findingFilter{State: findingOpen}}
	if v := q.Get("state"); slices.Contains(findingStates, v) {
		d.Filter.State = v
	}
	if v := q.Get("severity"); slices.Contains(wire.Severities, v) {
		d.Filter.Severity = v
	}
	if id, err := strconv.ParseInt(q.Get("target"), 10, 64); err == nil && id > 0 {
		d.Filter.TargetID = id
	}
	offset, err := offsetOf(q), error(nil)
	if d.Findings, d.Total, err = s.st.findings(r.Context(), d.Filter, d.Now, perPage, offset); err != nil {
		s.fail(w, r, "findings", err)
		return
	}
	if d.Targets, err = s.st.targets(r.Context()); err != nil {
		s.fail(w, r, "targets", err)
		return
	}
	d.Pager = newPager(q, offset, d.Total)
	q.Del("done")
	d.Back = q.Encode()
	p := s.newPage(w, r)
	p.Nav, p.Data = "findings", d
	s.render(w, http.StatusOK, "findings.html", p)
}

// handleFindingAccept takes the risk of a finding for some days; days=0 takes that back.
func (s *server) handleFindingAccept(w http.ResponseWriter, r *http.Request) {
	reason := strings.Join(strings.Fields(r.PostFormValue("reason")), " ")
	days, err := strconv.Atoi(r.PostFormValue("days"))
	if err != nil || days < 0 || days > maxAccept || (days > 0 && (reason == "" || utf8.RuneCountInString(reason) > 300)) {
		s.renderError(w, r, http.StatusUnprocessableEntity)
		return
	}
	if err := s.st.accept(r.Context(), pathID(r), reason, s.actor(r), days, s.now()); err != nil {
		s.failOr404(w, r, "accept", err)
		return
	}
	back, err := url.ParseQuery(r.PostFormValue("back"))
	if err != nil {
		back = url.Values{}
	}
	back.Set("done", map[bool]string{true: "accepted", false: "unaccepted"}[days > 0])
	http.Redirect(w, r, "/findings?"+back.Encode(), http.StatusSeeOther) // #nosec G710 -- our own path, encoded
}

type profilesData struct {
	Profiles []profile
	Used     map[string]int
	Excluded []string
	Done     string
}

func (s *server) handleProfiles(w http.ResponseWriter, r *http.Request) {
	ps, err := s.st.profiles(r.Context())
	if err != nil {
		s.fail(w, r, "profiles", err)
		return
	}
	ts, err := s.st.targets(r.Context())
	if err != nil {
		s.fail(w, r, "targets", err)
		return
	}
	d := profilesData{Profiles: ps, Used: map[string]int{}, Excluded: wire.AlwaysExcluded, Done: done(r.URL.Query())}
	for _, t := range ts {
		d.Used[t.Profile]++
	}
	p := s.newPage(w, r)
	p.Nav, p.Data = "profiles", d
	s.render(w, http.StatusOK, "profiles.html", p)
}

type profileForm struct {
	P          wire.Profile
	New        bool
	Bad        fieldErrors
	Severities []string
	MaxRate    int
	MaxConc    int
	MaxMinutes int
}

func (f profileForm) Has(sev string) bool { return slices.Contains(f.P.Severities, sev) }

func (s *server) renderProfileForm(w http.ResponseWriter, r *http.Request, status int, pr wire.Profile, isNew bool, bad fieldErrors) {
	l := s.settings()
	p := s.newPage(w, r)
	p.Nav, p.Data = "profiles", profileForm{P: pr, New: isNew, Bad: bad, Severities: wire.Severities, MaxRate: l.maxRate, MaxConc: l.maxConcurrency, MaxMinutes: l.maxMinutes}
	s.render(w, status, "profile_form.html", p)
}

func (s *server) handleProfileNew(w http.ResponseWriter, r *http.Request) {
	pr := seeds[0]
	pr.Name = ""
	s.renderProfileForm(w, r, http.StatusOK, s.settings().hold(pr), true, nil)
}

func (s *server) handleProfileEdit(w http.ResponseWriter, r *http.Request) {
	pr, err := s.st.profile(r.Context(), s.st.db, r.PathValue("name"))
	if err != nil {
		s.failOr404(w, r, "profile", err)
		return
	}
	s.renderProfileForm(w, r, http.StatusOK, pr.Profile, false, nil)
}

func words(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' })
}

// handleProfileSave adds a profile, or changes the one in the path.
func (s *server) handleProfileSave(w http.ResponseWriter, r *http.Request) {
	num := func(k string) int {
		n, err := strconv.Atoi(strings.TrimSpace(r.PostFormValue(k)))
		if err != nil {
			return -1 // no range has it
		}
		return n
	}
	pr := wire.Profile{Name: r.PostFormValue("name"), Rate: num("rate"), Concurrency: num("concurrency"), TimeoutSeconds: num("timeout_seconds"), Retries: num("retries"),
		MaxMinutes: num("max_minutes"), Severities: r.PostForm["severities"], ExcludeTags: words(r.PostFormValue("exclude_tags")), ExcludeTemplates: words(r.PostFormValue("exclude_templates"))}
	isNew := r.PathValue("name") == ""
	if !isNew {
		pr.Name = r.PathValue("name")
	}
	pr, bad := checkProfile(pr, s.settings())
	if bad["name"] == "" {
		_, err := s.st.profile(r.Context(), s.st.db, pr.Name)
		switch {
		case err != nil && !errors.Is(err, errNotFound):
			s.fail(w, r, "profile", err)
			return
		case !isNew && err != nil:
			s.renderError(w, r, http.StatusNotFound)
			return
		case isNew && err == nil:
			bad.add("name", "taken")
		}
	}
	if len(bad) > 0 {
		s.renderProfileForm(w, r, http.StatusUnprocessableEntity, pr, isNew, bad)
		return
	}
	if err := s.st.saveProfile(r.Context(), pr, s.actor(r), s.now()); err != nil {
		s.fail(w, r, "save profile", err)
		return
	}
	log.Printf("profile %s saved by %q", pr.Name, s.actor(r))
	http.Redirect(w, r, "/profiles?done=saved", http.StatusSeeOther)
}

func (s *server) handleProfileDelete(w http.ResponseWriter, r *http.Request) {
	key := "deleted"
	if err := s.st.deleteProfile(r.Context(), r.PathValue("name")); errors.Is(err, errBusy) {
		key = "in_use"
	} else if err != nil {
		s.fail(w, r, "delete profile", err)
		return
	}
	http.Redirect(w, r, "/profiles?done="+key, http.StatusSeeOther)
}
