package scan

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"slices"
	"sync/atomic"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/valida/internal/wire"
)

// The brake asks the target for its front page while nuclei works, and stops the round when the
// answers become much slower than before, or stop coming.

const (
	baselineProbes = 5
	probeLimit     = 10 * time.Second
)

type prober struct {
	c   *http.Client
	url string
	xfp bool // say X-Forwarded-Proto: https, as the edge does
}

func newProber(r *relay, target string) *prober {
	d := &net.Dialer{Timeout: probeLimit}
	return &prober{url: target, xfp: r.https && r.internal, c: &http.Client{
		Timeout: probeLimit,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return d.DialContext(ctx, "tcp", r.local()) // the relay, whatever the name
			},
			TLSClientConfig:   &tls.Config{ServerName: r.host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, // #nosec G402 -- only asks "do you answer?"; the relay's own certificate
			DisableKeepAlives: true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// probe asks once: how long it took, and the status (0: no answer).
func (p *prober) probe(ctx context.Context) (time.Duration, int) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.url, nil)
	if err != nil {
		return 0, 0
	}
	req.Header.Set("User-Agent", "valida")
	if p.xfp {
		req.Header.Set("X-Forwarded-Proto", "https")
	}
	start := time.Now()
	res, err := p.c.Do(req)
	if err != nil {
		return time.Since(start), 0
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
	return time.Since(start), res.StatusCode
}

// baseline is the target at rest: the median of a few probes. ok is false when most got no answer.
func (p *prober) baseline(ctx context.Context, pause time.Duration) (median time.Duration, status int, ok bool) {
	var ds []time.Duration
	for i := range baselineProbes {
		if i > 0 && !sleep(ctx, pause) {
			break
		}
		if d, s := p.probe(ctx); s != 0 {
			ds, status = append(ds, d), s
		}
	}
	if len(ds) <= baselineProbes/2 {
		return 0, 0, false
	}
	slices.Sort(ds)
	return ds[len(ds)/2], status, true
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// watch probes every pause until ctx ends, and returns the reason to stop, "" when ctx ended.
func (p *prober) watch(ctx context.Context, b wire.Brake, base time.Duration, status int, pause time.Duration, latest, peak *atomic.Int64) string {
	limit := max(base*time.Duration(b.SlowFactor), time.Duration(b.SlowFloor)*time.Millisecond)
	slow, failing := 0, 0
	for sleep(ctx, pause) {
		d, s := p.probe(ctx)
		if ctx.Err() != nil {
			return ""
		}
		latest.Store(d.Milliseconds())
		peak.Store(max(peak.Load(), d.Milliseconds()))
		switch {
		case s == 0 || (s >= 500 && status < 500):
			failing, slow = failing+1, slow+1 // an answer that never came is slow too
		case d > limit:
			failing, slow = 0, slow+1
		default:
			failing, slow = 0, 0
		}
		if failing >= b.Strikes {
			return wire.ReasonFailing
		}
		if slow >= b.Strikes {
			return wire.ReasonSlow
		}
	}
	return ""
}
