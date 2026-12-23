package scan

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/valida/internal/wire"
)

// Scanner runs the rounds: Nuclei and Home, then Versions.
type Scanner struct {
	Nuclei  string // the program
	Home    string // where the image keeps templates/ and nuclei's own .config/
	Version string // nuclei's
	Release string // the templates'

	ProbeEvery time.Duration // between the brake's probes (default 5 s)

	look     lookup
	loopback bool // tests: the target is on this machine
	roots    *x509.CertPool
}

const (
	maxFindings = 2000
	minRequests = 100 // fewer than this is not a scan
)

func (s *Scanner) templates() string { return filepath.Join(s.Home, "templates") }

// settle gives nuclei a home it can write to, with the image's settings: the list of templates
// nuclei's authors say not to run (.nuclei-ignore) is one of them.
func (s *Scanner) settle(work string) error {
	from := filepath.Join(s.Home, ".config")
	if _, err := os.Stat(from); err != nil {
		return err
	}
	return os.CopyFS(filepath.Join(work, ".config"), os.DirFS(from))
}

// Live is how a round is going, for the heartbeat.
type Live struct{ requests, planned, latency atomic.Int64 }

// Progress is the heartbeat's body.
func (l *Live) Progress(claim string) wire.Progress {
	return wire.Progress{Claim: claim, Requests: l.requests.Load(), Planned: l.planned.Load(), Latency: int(l.latency.Load())}
}

// ErrCanceled is the cause of a context the panel ended.
var ErrCanceled = errors.New("canceled")

// Run does one round and says how it went. It returns only when nuclei is gone.
func (s *Scanner) Run(ctx context.Context, j wire.Job, live *Live) (res wire.Result) {
	start := time.Now()
	res = wire.Result{Claim: j.Claim, NucleiVersion: s.Version, TemplatesVersion: s.Release, Findings: []wire.Finding{}, Covered: []string{}}
	defer func() { res.Seconds = int(time.Since(start).Seconds()) }()
	bad := func(reason string) wire.Result { res.Valid, res.Reason = false, reason; return res }

	ctx, stop := context.WithDeadline(ctx, j.Deadline)
	defer stop()
	ended := func() string { // why ctx is over
		switch {
		case errors.Is(context.Cause(ctx), context.DeadlineExceeded):
			return wire.ReasonTime
		case errors.Is(context.Cause(ctx), ErrCanceled):
			return wire.ReasonCanceled
		}
		return wire.ReasonScanner // the scanner itself is going away
	}
	look, every := s.look, s.ProbeEvery
	if look == nil {
		look = systemLookup
	}
	if every == 0 {
		every = 5 * time.Second
	}
	r, err := newRelay(ctx, j.Target, look, s.loopback, j.Kind == wire.KindCheck, s.roots)
	if errors.Is(err, errAddress) {
		return bad(wire.ReasonAddress)
	} else if err != nil {
		log.Printf("round %d: %v", j.ID, err)
		return bad(wire.ReasonScanner)
	}
	defer r.Close()

	p := newProber(r, j.Target.URL)
	base, status, ok := p.baseline(ctx, every/10)
	if ctx.Err() != nil {
		return bad(ended())
	}
	if !ok {
		return bad(wire.ReasonDown)
	}
	res.Baseline, res.Peak = int(base.Milliseconds()), int(base.Milliseconds())
	live.latency.Store(base.Milliseconds())
	if j.Kind == wire.KindCheck {
		res.Valid = true
		return res
	}

	work, err := os.MkdirTemp("", "valida-scan-")
	if err != nil {
		log.Printf("round %d: %v", j.ID, err)
		return bad(wire.ReasonScanner)
	}
	defer os.RemoveAll(work)
	args, err := s.args(j, r, work)
	if err == nil {
		err = s.settle(work)
	}
	if err != nil {
		log.Printf("round %d: %v", j.ID, err)
		return bad(wire.ReasonScanner)
	}

	// nuclei and the brake run together; whichever ends first ends the other
	runCtx, end := context.WithCancel(ctx)
	defer end()
	var peak atomic.Int64
	peak.Store(base.Milliseconds())
	braked := make(chan string, 1)
	go func() {
		why := p.watch(runCtx, j.Brake, base, status, every, &live.latency, &peak)
		if why != "" {
			r.Close() // the target rests now, not when nuclei has noticed
			end()
		}
		braked <- why
	}()
	runErr := s.nuclei(runCtx, args, work, live, &res)
	end()
	why := <-braked
	res.Peak = int(peak.Load())
	res.Findings, err = readFindings(filepath.Join(work, "found.jsonl"))
	switch {
	case why != "":
		return bad(why)
	case ctx.Err() != nil:
		return bad(ended())
	case runErr != nil:
		log.Printf("round %d: nuclei: %v", j.ID, runErr)
		return bad(wire.ReasonScanner)
	case err != nil:
		log.Printf("round %d: findings: %v", j.ID, err)
		return bad(wire.ReasonScanner)
	}
	if d, st := p.probe(ctx); st == 0 { // alive at the start, dead at the end
		res.Peak = max(res.Peak, int(d.Milliseconds()))
		return bad(wire.ReasonFailing)
	}
	refused := r.refusals.Load()
	if !r.internal && status != http.StatusForbidden {
		// between us and a public address there may be a firewall that answers 403 to a scanner; an
		// app reached from inside says 403 for reasons of its own
		refused += r.forbidden.Load()
	}
	if reason := judge(res, r.answers.Load(), refused); reason != "" {
		return bad(reason)
	}
	res.Covered = s.covered(ctx, j, r, work)
	res.Valid = true
	return res
}

// judge says why a round that ended by itself is still not a scan: nuclei gives a host up after
// too many errors and exits 0, and an app that turns everything away looks clean.
func judge(r wire.Result, answers, refusals int64) string {
	switch {
	case r.Requests < minRequests:
		return wire.ReasonFew
	case r.Requests*10 < r.Planned*9:
		return wire.ReasonEarly
	case r.Errors*10 > r.Requests:
		return wire.ReasonErrors
	case answers == 0 || refusals*2 > answers: // nothing counted proves nothing
		return wire.ReasonRefused
	}
	return ""
}

var (
	safeTag      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	safeTemplate = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

// SafeTag and SafeTemplate say whether a name may reach nuclei's command line.
func SafeTag(s string) bool      { return safeTag.MatchString(s) }
func SafeTemplate(s string) bool { return safeTemplate.MatchString(s) }

// filters is which templates run: only HTTP ones, never those that may hurt.
func (s *Scanner) filters(p wire.Profile) ([]string, error) {
	for _, v := range p.Severities {
		if !slices.Contains(wire.Severities, v) {
			return nil, fmt.Errorf("severity %q", v)
		}
	}
	if len(p.Severities) == 0 {
		return nil, errors.New("no severity")
	}
	tags := slices.Clone(wire.AlwaysExcluded)
	for _, t := range p.ExcludeTags {
		if !SafeTag(t) {
			return nil, fmt.Errorf("tag %q", t)
		}
		tags = append(tags, t)
	}
	a := []string{"-t", s.templates(), "-ud", s.templates(), "-pt", "http", "-s", strings.Join(p.Severities, ","), "-etags", strings.Join(tags, ","),
		"-duc", "-dut", "-ni", "-nc", "-silent"}
	if len(p.ExcludeTemplates) > 0 {
		for _, t := range p.ExcludeTemplates {
			if !SafeTemplate(t) {
				return nil, fmt.Errorf("template %q", t)
			}
		}
		a = append(a, "-eid", strings.Join(p.ExcludeTemplates, ","))
	}
	return a, nil
}

// args is nuclei's command line, from typed settings only: nothing typed by a person is an option.
func (s *Scanner) args(j wire.Job, r *relay, work string) ([]string, error) {
	p := j.Profile
	if p.Rate < 1 || p.Concurrency < 1 || p.TimeoutSeconds < 1 || p.Retries < 0 {
		return nil, errors.New("profile without limits")
	}
	a, err := s.filters(p)
	if err != nil {
		return nil, err
	}
	resolvers := filepath.Join(work, "resolvers")
	if err := os.WriteFile(resolvers, []byte(r.resolver()+"\n"), 0o600); err != nil {
		return nil, err
	}
	a = append([]string{"-u", j.Target.URL}, a...)
	a = append(a, "-r", resolvers, "-rl", strconv.Itoa(p.Rate), "-c", strconv.Itoa(p.Concurrency), "-bs", "1",
		"-timeout", strconv.Itoa(p.TimeoutSeconds), "-retries", strconv.Itoa(p.Retries), "-mhe", "1000",
		"-fhr", // a redirect is followed on the same host only: one to an IP number would not need our name server
		"-or", "-stats", "-sj", "-si", "5", "-jsonl", "-o", filepath.Join(work, "found.jsonl"))
	if r.https && r.internal {
		a = append(a, "-H", "X-Forwarded-Proto: https")
	}
	return a, nil
}

// command is nuclei in a process group of its own, with nothing of ours in its environment.
func (s *Scanner) command(ctx context.Context, work string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, s.Nuclei, args...) // #nosec G204 -- our program; args() builds the options // nosemgrep: dangerous-exec-command
	c.Dir = work
	c.Env = []string{"HOME=" + work, "TMPDIR=" + work, "PATH=/usr/local/bin:/usr/bin:/bin", "DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true"}
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.Cancel = func() error { return syscall.Kill(-c.Process.Pid, syscall.SIGKILL) }
	c.WaitDelay = 5 * time.Second
	return c
}

// number is how nuclei writes its counters: as text, or as numbers.
type number int64

func (n *number) UnmarshalJSON(b []byte) error {
	v, err := strconv.ParseFloat(strings.Trim(string(b), `"`), 64)
	if err != nil {
		return nil // a counter we cannot read stays at zero, and the round is not valid
	}
	*n = number(v)
	return nil
}

func (s *Scanner) nuclei(ctx context.Context, args []string, work string, live *Live, res *wire.Result) error {
	c := s.command(ctx, work, args...)
	c.Stdout = io.Discard
	pr, pw := io.Pipe()
	c.Stderr = pw
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(pr)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			var st struct{ Templates, Requests, Total, Errors number }
			b := sc.Bytes()
			if len(b) == 0 || b[0] != '{' || json.Unmarshal(b, &st) != nil {
				if bytes.Contains(b, []byte("[FTL]")) { // why it would not run
					log.Printf("nuclei: %s", clip(string(b), 300))
				}
				continue
			}
			res.Templates, res.Requests, res.Planned, res.Errors = int64(st.Templates), int64(st.Requests), int64(st.Total), int64(st.Errors)
			live.requests.Store(res.Requests)
			live.planned.Store(res.Planned)
		}
		_, _ = io.Copy(io.Discard, pr)
	}()
	err := c.Run()
	pw.Close()
	<-done
	return err
}

// readFindings keeps what may be kept of nuclei's lines: never a request or a response.
func readFindings(file string) ([]wire.Finding, error) {
	out := []wire.Finding{}
	f, err := os.Open(file) // #nosec G304 -- in our own temporary folder
	if errors.Is(err, os.ErrNotExist) {
		return out, nil // nuclei writes none when there is nothing
	} else if err != nil {
		return out, err
	}
	defer f.Close()
	seen := map[wire.Finding]bool{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		var l struct {
			Template string `json:"template-id"`
			Matcher  string `json:"matcher-name"`
			At       string `json:"matched-at"`
			Info     struct{ Name, Severity string }
		}
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil {
			return out, errors.New("a line that is not JSON")
		}
		k := wire.Finding{Template: clip(l.Template, 128), Name: clip(l.Info.Name, 200), Severity: l.Info.Severity, Matcher: clip(l.Matcher, 128), Path: pathOf(l.At)}
		if !SafeTemplate(k.Template) || !slices.Contains(wire.Severities, k.Severity) || seen[k] {
			continue
		}
		seen[k] = true
		if len(out) == maxFindings {
			return out, errors.New("too many findings")
		}
		out = append(out, k)
	}
	return out, sc.Err()
}

// pathOf is the path alone: a query string may carry a token.
func pathOf(at string) string {
	u, err := url.Parse(at)
	if err != nil || u.Host == "" {
		return "/"
	}
	p := u.EscapedPath()
	if p == "" {
		p = "/"
	}
	return clip(p, 300)
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f {
			return -1
		}
		return r
	}, s), "")
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}

// covered is which of the templates with an open finding this round really ran.
func (s *Scanner) covered(ctx context.Context, j wire.Job, r *relay, work string) []string {
	out, ids := []string{}, []string{}
	for _, id := range j.OpenTemplates {
		if SafeTemplate(id) {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return out
	}
	a, err := s.filters(j.Profile)
	if err != nil {
		return out
	}
	b, err := s.command(ctx, work, append(a, "-tl", "-id", strings.Join(ids, ","))...).Output()
	if err != nil {
		log.Printf("round %d: the list of templates: %v", j.ID, err)
		return out // nothing is closed: the safe side
	}
	listed := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		listed[strings.TrimSuffix(path.Base(strings.TrimSpace(l)), ".yaml")] = true
	}
	for _, id := range ids {
		if listed[id] {
			out = append(out, id)
		}
	}
	return out
}

// Versions asks nuclei and the templates' folder what they are.
func (s *Scanner) Versions(ctx context.Context) error {
	work, err := os.MkdirTemp("", "valida-scan-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	b, err := s.command(ctx, work, "-version", "-duc").CombinedOutput()
	m := regexp.MustCompile(`v(\d+\.\d+\.\d+)`).FindSubmatch(b)
	if err != nil || m == nil {
		return fmt.Errorf("%s -version did not answer: %v", s.Nuclei, err)
	}
	s.Version = string(m[1])
	if _, err := os.ReadDir(filepath.Join(s.templates(), "http")); err != nil {
		return fmt.Errorf("the templates: %w", err)
	}
	if _, err := os.Stat(filepath.Join(s.Home, ".config", "nuclei", ".nuclei-ignore")); err != nil {
		return fmt.Errorf("nuclei's list of templates to leave out: %w", err)
	}
	var c struct {
		Version string `json:"nuclei-templates-version"`
	}
	b, err = os.ReadFile(filepath.Join(s.Home, ".config", "nuclei", ".templates-config.json")) // #nosec G304 -- our own image
	if err != nil || json.Unmarshal(b, &c) != nil || c.Version == "" {
		return errors.New("the templates have no version")
	}
	s.Release = clip(c.Version, 40)
	return nil
}
