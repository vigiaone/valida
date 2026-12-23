package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"gitlab.gutocarvalho.net/open/vigia/valida/internal/scan"
	"gitlab.gutocarvalho.net/open/vigia/valida/internal/wire"
)

// The scanner (`valida scan`): the only part that talks to the targets, in an image of its own
// with nuclei and its templates. It has no database and no secret but one token (scope scan:run),
// so what nuclei meets out there finds nothing here: it asks the panel for a round, keeps the
// claim alive, and hands in one result. Losing the claim ends nuclei.

const (
	askEvery    = 10 * time.Second
	beatEvery   = 15 * time.Second
	handInTries = 20 // a result is offered for some minutes: the panel may be restarting
)

type scannerClient struct {
	url, token string
	http       *http.Client
	scan       *scan.Scanner

	ask, beat, retry time.Duration
}

// runScanner is `valida scan`.
func runScanner(errw io.Writer) int {
	fail := func(err error) int { fmt.Fprintln(errw, err); return 2 }
	e, err := loadEnv()
	if err != nil {
		return fail(err)
	}
	if os.Getenv(envPrefix+"_DB") != "" || e.authDB != "" { // what it scans could reach them through it
		return fail(fmt.Errorf("the scanner has no database: remove %s_DB and %s_AUTH_DB from its environment", envPrefix, envPrefix))
	}
	_, cfg, err := openConfig(e.config, nil)
	if err != nil {
		return fail(err)
	}
	token := ""
	if cfg.Scanner.TokenEnv != "" {
		token = strings.TrimSpace(os.Getenv(cfg.Scanner.TokenEnv))
	}
	if cfg.Scanner.URL == "" || token == "" {
		return fail(errors.New("the scanner needs scanner.url and scanner.token_env in the config file, and that variable set"))
	}
	home := os.Getenv("HOME")
	s := &scan.Scanner{Nuclei: "nuclei", Home: home}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := s.Versions(ctx); err != nil {
		return fail(err)
	}
	log.Printf("%s %s scanner started: nuclei %s, templates %s", appName, version, s.Version, s.Release)
	c := &scannerClient{url: strings.TrimRight(cfg.Scanner.URL, "/") + "/api/v1/scanner", token: token, scan: s,
		http: &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		ask:  askEvery, beat: beatEvery, retry: askEvery}
	c.run(ctx)
	return 0
}

// run takes scans one at a time and, beside them, the short connection tests: nobody waits an
// hour to hear that an address is wrong.
func (c *scannerClient) run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, kind := range []string{wire.KindScan, wire.KindCheck} {
		wg.Go(func() {
			for ctx.Err() == nil {
				worked, err := c.once(ctx, kind)
				if err != nil && ctx.Err() == nil {
					log.Printf("%s: %v", kind, err)
				}
				if !worked {
					pause(ctx, c.ask)
				}
			}
		})
	}
	wg.Wait()
}

func pause(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// once asks for one round and does it.
func (c *scannerClient) once(ctx context.Context, kind string) (worked bool, err error) {
	var reply struct {
		Job *wire.Job `json:"job"`
	}
	if err := c.call(ctx, "/claim", wire.ClaimRequest{Kind: kind, NucleiVersion: c.scan.Version, TemplatesVersion: c.scan.Release}, &reply); err != nil {
		return false, err
	}
	if reply.Job == nil {
		return false, nil
	}
	j := *reply.Job
	log.Printf("round %d: %s of %s started", j.ID, j.Kind, j.Target.Name)
	roundCtx, end := context.WithCancelCause(ctx)
	defer end(nil)
	live := &scan.Live{}
	var beats sync.WaitGroup
	beats.Go(func() { c.keep(roundCtx, end, j, live) })
	res := c.scan.Run(roundCtx, j, live)
	lost := errors.Is(context.Cause(roundCtx), errClaim)
	end(nil)
	beats.Wait()
	log.Printf("round %d: valid=%v reason=%q requests=%d findings=%d seconds=%d", j.ID, res.Valid, res.Reason, res.Requests, len(res.Findings), res.Seconds)
	if lost {
		return true, errClaim
	}
	return true, c.handIn(ctx, j.ID, res)
}

// keep tells the panel the round is alive, and ends it when the panel says so, or when the panel
// has not answered for so long that it has already given the round up.
func (c *scannerClient) keep(ctx context.Context, end context.CancelCauseFunc, j wire.Job, live *scan.Live) {
	last := time.Now()
	for {
		pause(ctx, c.beat)
		if ctx.Err() != nil {
			return
		}
		var reply wire.ProgressReply
		err := c.call(ctx, fmt.Sprintf("/rounds/%d/heartbeat", j.ID), live.Progress(j.Claim), &reply)
		switch {
		case errors.Is(err, errClaim) || (err != nil && time.Since(last) > claimLease):
			end(errClaim)
			return
		case err != nil:
			if ctx.Err() == nil {
				log.Printf("round %d: heartbeat: %v", j.ID, err)
			}
		case reply.Cancel:
			end(scan.ErrCanceled)
			return
		default:
			last = time.Now()
		}
	}
}

// handIn delivers the result, also while the scanner is being stopped.
func (c *scannerClient) handIn(ctx context.Context, id int64, res wire.Result) error {
	ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
	defer stop()
	var err error
	for range handInTries {
		var ok struct{}
		if err = c.call(ctx, fmt.Sprintf("/rounds/%d/result", id), res, &ok); err == nil || errors.Is(err, errClaim) || errors.Is(err, errRefused) {
			return err
		}
		pause(ctx, c.retry)
	}
	return fmt.Errorf("round %d: the result was not delivered: %w", id, err)
}

var errRefused = errors.New("the panel refused it")

// call posts one JSON body. The panel's text never gets into an error: only its status does.
func (c *scannerClient) call(ctx context.Context, path string, in, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusConflict:
		return errClaim
	case res.StatusCode == http.StatusBadRequest || res.StatusCode == http.StatusUnprocessableEntity:
		return fmt.Errorf("%w (%d)", errRefused, res.StatusCode)
	case res.StatusCode != http.StatusOK:
		return fmt.Errorf("the panel answered %d", res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(out)
}
