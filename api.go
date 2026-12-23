package main

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/api"
	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/metrics"
	"gitlab.gutocarvalho.net/open/vigia/valida/internal/wire"
)

// The API (/api/v1) follows goweb's API standard (docs/api-standard.md there, decisions 0008
// and 0009): reads with a token or a signed-in session, writes only with a Bearer token holding
// the route's scope (never a session: the API has no CSRF). openapi.yaml is the contract: served
// at /api/v1/openapi.json, shown on /api-docs, and held against the routes by api_test.go.
// Change both together.

//go:embed openapi.yaml
var openapiDoc []byte

const (
	scopeTargets = "targets:write" // the targets, and "run now"
	scopeScan    = "scan:run"      // the scanner's: claim a round, report on it
	maxAPIBody   = 64 << 10
	maxResult    = 4 << 20 // a scanner's result, findings included

	codeBusy   = "busy"           // a round of this target already waits or runs
	codeWindow = "outside_window" // a scan now needs "outside_window": true
	codeClaim  = "claim_lost"     // the round is no longer this scanner's
)

// apiRoutes registers the API and returns its router (the tests hold its routes against
// openapi.yaml).
func (s *server) apiRoutes(mux *http.ServeMux) *api.Router {
	read := func(h http.Handler) http.Handler { return s.auth.RequireToken(s.tokens, auth.Viewer, h) }
	scoped := func(scope string, h http.HandlerFunc) http.Handler { return s.auth.RequireScope(s.tokens, scope, h) }
	r := api.NewRouter(mux, read) // unknown /api/v1 paths: JSON 404, still behind the guard
	r.Handle("GET /health", read(http.HandlerFunc(s.apiHealth)))
	r.Handle("GET /summary", read(http.HandlerFunc(s.apiSummary)))
	r.Handle("GET /targets", read(http.HandlerFunc(s.apiTargets)))
	r.Handle("PUT /targets/{name}", scoped(scopeTargets, s.apiTargetPut))
	r.Handle("DELETE /targets/{name}", scoped(scopeTargets, s.apiTargetDelete))
	r.Handle("POST /targets/{name}/rounds", scoped(scopeTargets, s.apiTargetRun))
	r.Handle("GET /rounds", read(http.HandlerFunc(s.apiRounds)))
	r.Handle("GET /findings", read(http.HandlerFunc(s.apiFindings)))
	r.Handle("POST /scanner/claim", scoped(scopeScan, s.apiClaim))
	r.Handle("POST /scanner/rounds/{id}/heartbeat", scoped(scopeScan, s.apiHeartbeat))
	r.Handle("POST /scanner/rounds/{id}/result", scoped(scopeScan, s.apiResult))
	if err := r.ServeSpec(openapiDoc); err != nil {
		panic(err) // the embedded document is checked by the tests
	}
	return r
}

func (s *server) apiFail(w http.ResponseWriter, what string, err error) {
	log.Printf("api %s: %v", what, err)
	api.Error(w, http.StatusInternalServerError, api.CodeInternal, "internal error, logged")
}

// GET /api/v1/health: the database, the worker's pulse and the config file.
func (s *server) apiHealth(w http.ResponseWriter, r *http.Request) {
	api.WriteHealth(w, s.health(r.Context()))
}

// newMetrics is what /metrics shows (goweb metrics): the requests and the health's checks.
func (s *server) newMetrics() *metrics.Registry {
	m := metrics.New(appName, version)
	m.Health(s.health)
	return m
}

// health is the answer of /api/v1/health, read by /metrics too.
func (s *server) health(ctx context.Context) api.Health {
	h := api.Health{App: appName, Version: version, Checks: map[string]api.Check{}}
	now := s.now()
	if err := s.st.db.PingContext(ctx); err != nil {
		log.Printf("health: database: %v", err)
		h.Checks["database"] = api.Check{Status: api.StatusDown, Detail: "unreachable"}
	} else {
		h.Checks["database"] = api.Check{Status: api.StatusOK, At: api.Time(now)}
	}
	seen, err := s.st.jobs.WorkerLastSeen()
	switch {
	case err != nil:
		h.Checks["worker"] = api.Check{Status: api.StatusDegraded, Detail: "unknown"}
	case seen.IsZero():
		h.Checks["worker"] = api.Check{Status: api.StatusDegraded, Detail: "has not run yet"}
	case now.Sub(seen) > 3*workerTick:
		h.Checks["worker"] = api.Check{Status: api.StatusDegraded, Detail: "late", At: api.Time(seen)}
	default:
		h.Checks["worker"] = api.Check{Status: api.StatusOK, At: api.Time(seen)}
	}
	at, _, err := s.st.pulse(ctx, pulseScanner)
	switch {
	case err != nil:
		h.Checks["scanner"] = api.Check{Status: api.StatusDegraded, Detail: "unknown"}
	case at.IsZero():
		h.Checks["scanner"] = api.Check{Status: api.StatusDegraded, Detail: "has not asked for work yet"}
	case now.Sub(at) > scannerLate:
		h.Checks["scanner"] = api.Check{Status: api.StatusDegraded, Detail: "late", At: api.Time(at)}
	default:
		h.Checks["scanner"] = api.Check{Status: api.StatusOK, At: api.Time(at)}
	}
	if s.rl != nil {
		_, st := s.rl.Current()
		c := api.Check{Status: api.StatusOK, At: api.Time(st.LoadedAt)}
		if st.Err != nil || st.FromLastGood {
			c = api.Check{Status: api.StatusDegraded, Detail: "the file was refused; the last good one is in use", At: api.Time(st.LoadedAt)}
		}
		h.Checks["config"] = c
	}
	return h
}

// who names the token that wrote.
func who(r *http.Request) string {
	if t, ok := auth.TokenFrom(r); ok {
		return "token:" + t.Name
	}
	return "token"
}

// readBody decodes one JSON object with known fields only; it answers 400 itself.
func readBody(w http.ResponseWriter, r *http.Request, limit int64, into any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil || dec.Decode(&struct{}{}) != io.EOF {
		api.Error(w, http.StatusBadRequest, api.CodeBadJSON, "one JSON object with the documented fields")
		return false
	}
	return true
}

type apiRound struct {
	ID        int64   `json:"id"`
	Target    string  `json:"target"`
	Status    string  `json:"status"`
	Valid     bool    `json:"valid"`
	Reason    string  `json:"reason,omitempty"`
	CreatedBy string  `json:"created_by"`
	CreatedAt *string `json:"created_at"`
	Started   *string `json:"started_at"`
	Finished  *string `json:"finished_at"`
	Profile   string  `json:"profile"`
	Seconds   int     `json:"seconds"`
	Templates int64   `json:"templates"`
	Requests  int64   `json:"requests"`
	Planned   int64   `json:"planned"`
	Errors    int64   `json:"errors"`
	Baseline  int     `json:"baseline_ms"`
	Peak      int     `json:"peak_ms"`
	Nuclei    string  `json:"nuclei_version"`
	Release   string  `json:"templates_version"`
	Found     int     `json:"found"`
	New       int     `json:"new"`
	Gone      int     `json:"gone"`
}

func apiRoundOf(r round) apiRound {
	return apiRound{ID: r.ID, Target: r.Target, Status: r.Status, Valid: r.Valid, Reason: r.Reason, CreatedBy: r.CreatedBy, CreatedAt: api.Time(r.CreatedAt),
		Started: api.Time(r.Started), Finished: api.Time(r.Finished), Profile: r.Profile, Seconds: r.Seconds, Templates: r.Templates, Requests: r.Requests, Planned: r.Planned,
		Errors: r.Errors, Baseline: r.Baseline, Peak: r.Peak, Nuclei: r.Nuclei, Release: r.Release, Found: r.Found, New: r.New, Gone: r.Gone}
}

type apiTarget struct {
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	Address   string    `json:"address"`
	Enabled   bool      `json:"enabled"`
	Days      []int     `json:"days"`
	At        string    `json:"at"`
	Profile   string    `json:"profile"`
	Next      *string   `json:"next_at"`
	Last      *apiRound `json:"last_round"`
	Open      counts    `json:"open"`
	UpdatedBy string    `json:"updated_by"`
	UpdatedAt *string   `json:"updated_at"`
}

func apiTargetOf(v targetView) apiTarget {
	out := apiTarget{Name: v.Name, URL: v.URL, Address: v.Address, Enabled: v.Enabled, Days: []int{}, At: v.At, Profile: v.Profile, Next: api.Time(v.Next), Open: v.Open,
		UpdatedBy: v.UpdatedBy, UpdatedAt: api.Time(v.UpdatedAt)}
	for _, d := range v.Days {
		out.Days = append(out.Days, int(d))
	}
	if v.Last.ID != 0 {
		r := apiRoundOf(v.Last)
		out.Last = &r
	}
	return out
}

// GET /api/v1/summary: the dashboard's numbers.
func (s *server) apiSummary(w http.ResponseWriter, r *http.Request) {
	d, err := s.dashboard(r.Context())
	if err != nil {
		s.apiFail(w, "summary", err)
		return
	}
	api.JSON(w, http.StatusOK, struct {
		Version  string  `json:"version"`
		Targets  int     `json:"targets"`
		Enabled  int     `json:"enabled"`
		Failing  int     `json:"failing"`
		Open     counts  `json:"open"`
		Accepted int     `json:"accepted"`
		Waiting  int     `json:"waiting"`
		Next     *string `json:"next_at"`
	}{version, len(d.Targets), d.Enabled, d.Failing, d.Open, d.Accepted, len(d.Waiting), api.Time(d.Next)})
}

// GET /api/v1/targets: all of them, by name.
func (s *server) apiTargets(w http.ResponseWriter, r *http.Request) {
	pg, err := api.ParsePage(r)
	if err != nil {
		api.Error(w, http.StatusBadRequest, api.CodeBadParameter, err.Error())
		return
	}
	vs, err := s.targetViews(r.Context())
	if err != nil {
		s.apiFail(w, "targets", err)
		return
	}
	out := []apiTarget{}
	for _, v := range vs[min(pg.Offset, len(vs)):min(pg.Offset+pg.Limit, len(vs))] {
		out = append(out, apiTargetOf(v))
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Targets []apiTarget `json:"targets"`
	}{version, api.List{Total: len(vs), Limit: pg.Limit, Offset: pg.Offset}, out})
}

// PUT /api/v1/targets/{name}: adds the target or replaces it whole.
func (s *server) apiTargetPut(w http.ResponseWriter, r *http.Request) {
	var b struct {
		URL     string `json:"url"`
		Address string `json:"address"`
		Enabled bool   `json:"enabled"`
		Days    []int  `json:"days"`
		At      string `json:"at"`
		Profile string `json:"profile"`
	}
	if !readBody(w, r, maxAPIBody, &b) {
		return
	}
	days := []string{}
	for _, d := range b.Days {
		days = append(days, strconv.Itoa(d))
	}
	old, err := s.st.targetNamed(r.Context(), r.PathValue("name"))
	if err != nil && !errors.Is(err, errNotFound) {
		s.apiFail(w, "target", err)
		return
	}
	t, bad, err := s.checkedTarget(r.Context(), target{ID: old.ID, Name: r.PathValue("name"), URL: b.URL, Address: b.Address, Enabled: b.Enabled, At: b.At, Profile: b.Profile}, days)
	if err == nil && len(bad) == 0 {
		t, err = s.st.saveTarget(r.Context(), t, who(r), s.now())
	}
	switch {
	case errors.Is(err, errTaken): // two at the same instant
		api.Error(w, http.StatusConflict, codeBusy, "the name was taken meanwhile")
		return
	case err != nil:
		s.apiFail(w, "save target", err)
		return
	case len(bad) > 0:
		p := api.Problem{Error: api.CodeInvalid, Message: "the target did not pass"}
		for _, f := range slices.Sorted(maps.Keys(bad)) {
			p.Fields = append(p.Fields, api.FieldError{Field: f, Code: bad[f]})
		}
		api.Fail(w, http.StatusUnprocessableEntity, p)
		return
	}
	log.Printf("target %s saved by %s", t.Name, who(r))
	status := http.StatusOK
	if old.ID == 0 {
		status = http.StatusCreated
	}
	v, err := s.targetView(r.Context(), t.ID)
	if err != nil {
		s.apiFail(w, "target", err)
		return
	}
	api.JSON(w, status, struct {
		Version string    `json:"version"`
		Target  apiTarget `json:"target"`
	}{version, apiTargetOf(v)})
}

// apiNamed finds the path's target; it answers 404 itself.
func (s *server) apiNamed(w http.ResponseWriter, r *http.Request) (target, bool) {
	t, err := s.st.targetNamed(r.Context(), r.PathValue("name"))
	if errors.Is(err, errNotFound) {
		api.Error(w, http.StatusNotFound, api.CodeNotFound, "no such target")
	} else if err != nil {
		s.apiFail(w, "target", err)
	}
	return t, err == nil
}

// DELETE /api/v1/targets/{name}: the target with its rounds and findings.
func (s *server) apiTargetDelete(w http.ResponseWriter, r *http.Request) {
	t, ok := s.apiNamed(w, r)
	if !ok {
		return
	}
	if err := s.st.deleteTarget(r.Context(), t.ID); errors.Is(err, errBusy) {
		api.Error(w, http.StatusConflict, codeBusy, "a round of this target is running")
		return
	} else if err != nil {
		s.apiFail(w, "delete target", err)
		return
	}
	log.Printf("target %s deleted by %s", t.Name, who(r))
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		Deleted string `json:"deleted"`
	}{version, t.Name})
}

// POST /api/v1/targets/{name}/rounds: a scan now, or as soon as the one running ends.
func (s *server) apiTargetRun(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Outside bool `json:"outside_window"`
	}
	if !readBody(w, r, maxAPIBody, &b) {
		return
	}
	t, ok := s.apiNamed(w, r)
	if !ok {
		return
	}
	id, err := s.runNow(r.Context(), t, who(r), b.Outside)
	switch {
	case errors.Is(err, errOutside):
		api.Error(w, http.StatusConflict, codeWindow, `outside the hours for scans; send {"outside_window": true} to scan anyway`)
	case errors.Is(err, errBusy):
		api.Error(w, http.StatusConflict, codeBusy, "a round of this target already waits or runs")
	case err != nil:
		s.apiFail(w, "run", err)
	default:
		api.JSON(w, http.StatusAccepted, struct {
			Version string `json:"version"`
			Round   int64  `json:"round"`
		}{version, id})
	}
}

// apiTargetFilter reads ?target=<name>; 0 is every target. It answers itself when ok is false.
func (s *server) apiTargetFilter(w http.ResponseWriter, r *http.Request) (id int64, ok bool) {
	name := r.URL.Query().Get("target")
	if name == "" {
		return 0, true
	}
	t, err := s.st.targetNamed(r.Context(), name)
	if errors.Is(err, errNotFound) {
		api.Error(w, http.StatusBadRequest, api.CodeBadParameter, "target: no such target")
	} else if err != nil {
		s.apiFail(w, "target", err)
	}
	return t.ID, err == nil
}

// GET /api/v1/rounds?target=: the scans, newest first.
func (s *server) apiRounds(w http.ResponseWriter, r *http.Request) {
	pg, err := api.ParsePage(r)
	if err != nil {
		api.Error(w, http.StatusBadRequest, api.CodeBadParameter, err.Error())
		return
	}
	id, ok := s.apiTargetFilter(w, r)
	if !ok {
		return
	}
	rs, total, err := s.st.rounds(r.Context(), id, pg.Limit, pg.Offset)
	if err != nil {
		s.apiFail(w, "rounds", err)
		return
	}
	out := []apiRound{}
	for _, v := range rs {
		out = append(out, apiRoundOf(v))
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Rounds []apiRound `json:"rounds"`
	}{version, api.List{Total: total, Limit: pg.Limit, Offset: pg.Offset}, out})
}

type apiFinding struct {
	ID       int64   `json:"id"`
	Target   string  `json:"target"`
	Template string  `json:"template"`
	Matcher  string  `json:"matcher,omitempty"`
	Path     string  `json:"path"`
	Name     string  `json:"name"`
	Severity string  `json:"severity"`
	State    string  `json:"state"`
	First    *string `json:"first_seen"`
	Last     *string `json:"last_seen"`
	Gone     *string `json:"gone_at"`
	Until    *string `json:"accepted_until"`
	Reason   string  `json:"accepted_reason,omitempty"`
	By       string  `json:"accepted_by,omitempty"`
}

// GET /api/v1/findings?state=open&target=&severity=: worst first.
func (s *server) apiFindings(w http.ResponseWriter, r *http.Request) {
	pg, err := api.ParsePage(r)
	if err != nil {
		api.Error(w, http.StatusBadRequest, api.CodeBadParameter, err.Error())
		return
	}
	q := r.URL.Query()
	f := findingFilter{State: findingOpen, Severity: q.Get("severity")}
	if v := q.Get("state"); v != "" {
		f.State = v
	}
	if !slices.Contains(findingStates, f.State) || (f.Severity != "" && !slices.Contains(wire.Severities, f.Severity)) {
		api.Error(w, http.StatusBadRequest, api.CodeBadParameter, "state is open, accepted, gone or all; severity is critical, high, medium or low")
		return
	}
	var ok bool
	if f.TargetID, ok = s.apiTargetFilter(w, r); !ok {
		return
	}
	now := s.now()
	fs, total, err := s.st.findings(r.Context(), f, now, pg.Limit, pg.Offset)
	if err != nil {
		s.apiFail(w, "findings", err)
		return
	}
	out := []apiFinding{}
	for _, v := range fs {
		out = append(out, apiFinding{ID: v.ID, Target: v.Target, Template: v.Template, Matcher: v.Matcher, Path: v.Path, Name: v.Name, Severity: v.Severity, State: v.State(now),
			First: api.Time(v.First), Last: api.Time(v.Last), Gone: api.Time(v.GoneAt), Until: api.Time(v.Until), Reason: v.Reason, By: v.By})
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		api.List
		Findings []apiFinding `json:"findings"`
	}{version, api.List{Total: total, Limit: pg.Limit, Offset: pg.Offset}, out})
}

// The scanner's side (scanner.go, internal/wire).

const (
	pulseScanner = "scanner"
	scannerLate  = 5 * time.Minute
)

// POST /api/v1/scanner/claim: the next round of a kind, or null.
func (s *server) apiClaim(w http.ResponseWriter, r *http.Request) {
	var c wire.ClaimRequest
	if !readBody(w, r, maxAPIBody, &c) {
		return
	}
	if (c.Kind != wire.KindScan && c.Kind != wire.KindCheck) || !versionText.MatchString(c.NucleiVersion) || !versionText.MatchString(c.TemplatesVersion) {
		api.Error(w, http.StatusBadRequest, api.CodeBadJSON, "kind is scan or check, the versions are plain")
		return
	}
	now, what := s.now(), "nuclei "+c.NucleiVersion+", templates "+c.TemplatesVersion
	at, old, err := s.st.pulse(r.Context(), pulseScanner)
	if err == nil && (old != what || now.Sub(at) > 30*time.Second) {
		err = s.st.beat(r.Context(), pulseScanner, what, now)
	}
	if err != nil {
		s.apiFail(w, "scanner pulse", err)
		return
	}
	j, err := s.st.claim(r.Context(), c.Kind, s.settings(), now)
	if err != nil {
		s.apiFail(w, "claim", err)
		return
	}
	api.JSON(w, http.StatusOK, struct {
		Version string    `json:"version"`
		Job     *wire.Job `json:"job"`
	}{version, j})
}

// apiRoundID reads {id}; it answers 400 itself.
func apiRoundID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		api.Error(w, http.StatusBadRequest, api.CodeBadParameter, "id is a positive number")
		return 0, false
	}
	return id, true
}

// POST /api/v1/scanner/rounds/{id}/heartbeat
func (s *server) apiHeartbeat(w http.ResponseWriter, r *http.Request) {
	id, ok := apiRoundID(w, r)
	var p wire.Progress
	if !ok || !readBody(w, r, maxAPIBody, &p) {
		return
	}
	cancel, err := s.st.progress(r.Context(), id, p, s.now())
	if errors.Is(err, errClaim) {
		api.Error(w, http.StatusConflict, codeClaim, "the round is no longer yours")
		return
	} else if err != nil {
		s.apiFail(w, "heartbeat", err)
		return
	}
	api.JSON(w, http.StatusOK, struct {
		Version string `json:"version"`
		wire.ProgressReply
	}{version, wire.ProgressReply{Cancel: cancel}})
}

// POST /api/v1/scanner/rounds/{id}/result: once per round.
func (s *server) apiResult(w http.ResponseWriter, r *http.Request) {
	id, ok := apiRoundID(w, r)
	var res wire.Result
	if !ok || !readBody(w, r, maxResult, &res) {
		return
	}
	if err := checkResult(res); err != nil {
		api.Fail(w, http.StatusUnprocessableEntity, api.Problem{Error: api.CodeInvalid, Message: "the result did not pass: " + err.Error()})
		return
	}
	rd, err := s.st.finish(r.Context(), id, res, s.now())
	if errors.Is(err, errClaim) {
		api.Error(w, http.StatusConflict, codeClaim, "the round is no longer yours")
		return
	} else if err != nil {
		s.apiFail(w, "result", err)
		return
	}
	log.Printf("round %d of %s: kind=%s valid=%v reason=%q found=%d new=%d gone=%d", rd.ID, rd.Target, rd.Kind, rd.Valid, rd.Reason, rd.Found, rd.New, rd.Gone)
	api.JSON(w, http.StatusOK, struct {
		Version string   `json:"version"`
		Round   apiRound `json:"round"`
	}{version, apiRoundOf(rd)})
}
