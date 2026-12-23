package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/base/goweb/jobs"
)

// The worker (`valida worker`): the same image as the panel, in its own container. On each tick it
// queues the scans that are due, writes down the slots nobody was there to run, and ends the
// rounds whose scanner went silent; once a day it forgets old rounds. It never touches a target:
// that is the scanner's work (scanner.go).

const (
	jobCleanup  = "cleanup"
	workerTick  = 30 * time.Second
	workerLease = 10 * time.Minute // a job longer than this is taken as dead and run again
)

type worker struct {
	st   *store
	rl   *confkit.Reloader[fileConfig] // nil without a file
	cfg  fileConfig
	now  func() time.Time
	logw io.Writer

	report func(ctx context.Context, now time.Time) error // report.go: finished rounds to the platform; nil = off
}

// runWorker is `valida worker [--once]`.
func runWorker(args []string, errw io.Writer) int {
	fs := flag.NewFlagSet(appName+" worker", flag.ContinueOnError)
	fs.SetOutput(errw)
	once := fs.Bool("once", false, "one tick and exit (debugging)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	e, err := loadEnv()
	if err != nil {
		fmt.Fprintln(errw, err)
		return 2
	}
	if e.authDB != "" { // the worker talks to the outside: it must not be able to write an account
		fmt.Fprintf(errw, "%s_AUTH_DB is the panel's: remove it from the worker's environment\n", envPrefix)
		return 2
	}
	st, err := openStore(e.db)
	if err != nil {
		fmt.Fprintln(errw, err)
		return 1
	}
	defer st.Close()
	rl, cfg, err := openConfig(e.config, confkit.DBLastGood{DB: st.db})
	if err != nil {
		fmt.Fprintln(errw, err)
		return 2
	}
	w := &worker{st: st, rl: rl, cfg: cfg, now: time.Now, logw: errw}
	if *once {
		if w.runner().TickOnce(context.Background()) {
			return 0
		}
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for _, start := range workerStarts { // optional parts (report.go)
		if err := start(ctx, w, e.listen); err != nil {
			fmt.Fprintln(errw, err)
			return 2
		}
	}
	log.Printf("%s %s worker started", appName, version)
	w.runner().Run(ctx)
	return 0
}

// runner is goweb's jobs loop with this app's jobs.
func (w *worker) runner() *jobs.Runner {
	return &jobs.Runner{
		Store:    w.st.jobs,
		Periodic: jobCleanup,
		Default:  jobs.Schedule{EveryHours: 24, Minute: 0, TZ: w.cfg.TimeZone}, // once a day, at midnight
		LastRun: func() (time.Time, error) {
			at, _, err := w.st.pulse(context.Background(), jobCleanup)
			return at, err
		},
		BeforeTick: func(now time.Time) { w.reload(); w.work(context.Background(), now) },
		Handlers:   map[string]jobs.Handler{jobCleanup: w.cleanup},
		Now:        w.now,
		Tick:       workerTick,
		Lease:      workerLease,
	}
}

// config is the file as it is now.
func (w *worker) config() fileConfig {
	if w.rl != nil {
		c, _ := w.rl.Current()
		return c
	}
	return w.cfg
}

// work is what every tick does. A step that fails is tried again on the next.
func (w *worker) work(ctx context.Context, now time.Time) {
	ctx, stop := context.WithTimeout(ctx, workerTick)
	defer stop()
	if err := w.st.sweep(ctx, now); err != nil {
		log.Printf("sweep: %v", err)
	}
	if n, err := w.st.plan(ctx, w.config().live(), now); err != nil {
		log.Printf("plan: %v", err)
	} else if n > 0 {
		log.Printf("plan: %d scans queued", n)
	}
	if w.report != nil {
		if err := w.report(ctx, now); err != nil {
			log.Printf("report: %v", err)
		}
	}
}

// reload takes a changed config file between jobs; a broken one is refused and the one in
// force stays (logged once per bad file).
func (w *worker) reload() {
	if w.rl == nil {
		return
	}
	_, before := w.rl.Current()
	changed, err := w.rl.Check()
	if err != nil {
		if before.Err == nil || before.Err.Error() != err.Error() {
			log.Printf("config: %s refused, keeping the one in force: %v", before.Path, err)
		}
		return
	}
	if changed {
		next, _ := w.rl.Current()
		if wait := restartOnly(w.cfg, next); len(wait) > 0 {
			log.Printf("config: %s changed; it takes effect on restart", strings.Join(wait, ", "))
		}
	}
}

// cleanup forgets the rounds older than scan.keep_days.
func (w *worker) cleanup(ctx context.Context, _ *jobs.Job, _ jobs.Schedule) (string, bool) {
	now := w.now()
	n, err := w.st.prune(ctx, now.AddDate(0, 0, -w.config().live().keep))
	if err == nil {
		err = w.st.beat(ctx, jobCleanup, "", now)
	}
	if err != nil {
		log.Printf("cleanup: %v", err)
		return "database error (see the worker's log)", false
	}
	return fmt.Sprintf("%d old rounds forgotten", n), true
}
