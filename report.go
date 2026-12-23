package main

// Reporting to vigia, the family's central platform (goweb decision 0013), and the headless
// mode that goes with it. Everything about it is in this file, plus its YAML keys
// (vigia_central, panel, instance) and its queue table (registered below). It is off by default:
// without vigia_central the app never sends anything.
//
// An app that will never report removes it: delete this file and report_test.go, the
// `reportKeys` line in config.go's fileConfig and the keys in config.example.yaml. It plugs in
// through init below; nothing else calls it. An existing PostgreSQL database keeps the
// goweb-report migration as applied, harmless (pgkit applies by name and ignores names it no
// longer lists).
//
// What the app reports is up to it: each kind's data is a Go type in goweb/report
// (report.KindRastreiaFinding, report.RegistraRound...), agreed with the platform. To report,
// add the component's kinds there first, then queue items in the same transaction as the change
// they describe: rep.Store.Enqueue(ctx, tx, report.Item{Kind: ..., Key: ..., At: ..., Data: ...}).
// What it sends is each finished scan (queueRounds), counts only.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/report"
	"gitlab.gutocarvalho.net/open/vigia/valida/internal/wire"
)

func init() {
	// the queue table, after the app's own migrations (they only append)
	optionalSQLite = append(optionalSQLite, report.Schema)
	optionalPG = append(optionalPG, report.PostgresMigrations...)
	configChecks = append(configChecks, func(c fileConfig) error { return c.reportKeys.check() })
	restartKeys = append(restartKeys, func(now, next fileConfig) []string {
		if now.reportKeys.differs(next.reportKeys) {
			return []string{"vigia_central/panel/instance"}
		}
		return nil
	})
	panelChecks = append(panelChecks, refuseHeadlessPanel)
	workerStarts = append(workerStarts, func(ctx context.Context, w *worker, listen string) error {
		if w.cfg.VigiaCentral.Enabled() {
			w.report = w.queueRounds
		}
		return startReporting(ctx, w.cfg, w.st.db, listen, w.pulse)
	})
}

// reportKeys are the file's keys for reporting (inline in fileConfig):
//
//	vigia_central:
//	  url: https://central.example
//	  token_env: VIGIA_CENTRAL_TOKEN   # the variable's name; it must start with VIGIA_CENTRAL_
//	panel: false                       # headless: no web panel, the worker collects and reports
//	instance: main                     # which installation, for the platform (default: host name)
type reportKeys struct {
	VigiaCentral report.Settings `yaml:"vigia_central"`
	Panel        *bool           `yaml:"panel"`
	Instance     string          `yaml:"instance"`
}

func (k reportKeys) check() error {
	if err := k.VigiaCentral.Check("vigia_central"); err != nil {
		return err
	}
	if k.headless() && !k.VigiaCentral.Enabled() {
		return errors.New("panel: false (headless) needs vigia_central: without a panel and without reporting nobody sees the app's work")
	}
	return nil
}

func (k reportKeys) headless() bool { return k.Panel != nil && !*k.Panel }

func (k reportKeys) differs(o reportKeys) bool {
	return k.VigiaCentral != o.VigiaCentral || k.headless() != o.headless() || k.Instance != o.Instance
}

// refuseHeadlessPanel stops `valida` (the web panel) in a headless installation.
func refuseHeadlessPanel(c fileConfig) error {
	if c.headless() {
		return fmt.Errorf("panel: false in the config file: this installation is headless; run only `%s worker`", appName)
	}
	return nil
}

// startReporting runs the reporter in the worker when vigia_central is set, and in a headless
// installation the worker's /healthz on a loopback address (the container healthcheck), with
// the reporter's state and the worker's pulse. Settings changes take effect on restart.
func startReporting(ctx context.Context, c fileConfig, db *sql.DB, listen string, pulse func() error) error {
	if !c.VigiaCentral.Enabled() {
		return nil
	}
	token, err := c.VigiaCentral.Token("vigia_central", os.Getenv) // read here, the only place that uses it
	if err != nil {
		return err
	}
	instance := c.Instance
	if instance == "" {
		instance, _ = os.Hostname()
	}
	rep := &report.Reporter{Store: &report.Store{DB: db}, URL: c.VigiaCentral.URL, Token: token, Component: appName,
		AppVersion: version, Instance: instance, Log: func(m string) { log.Print("report: " + m) }}
	go rep.Run(ctx)
	log.Printf("report: sending to %s", c.VigiaCentral.URL)
	if !c.headless() {
		return nil
	}
	if err := report.CheckLoopback(listen); err != nil {
		return fmt.Errorf("panel: false: %s_LISTEN: %w", envPrefix, err)
	}
	srv := &http.Server{Addr: listen, Handler: report.Health(rep, time.Hour, pulse),
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	go func() {
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("headless health: %v", err)
		}
	}()
	return nil
}

// reportBack is how far back a round is still sent. The counts that go with it are today's, so
// turning the reporting on later sends the last week and not the whole history.
const reportBack = 8 * 24 * time.Hour

// queueRounds puts the scans that ended since the last tick in the queue for the platform (goweb
// report.ValidaRound), each once: the item and the mark go in the same transaction. It is the
// worker's, not the panel's, because a round can also end without a scanner: missed or lost.
// Counts only: no address, test or path.
func (w *worker) queueRounds(ctx context.Context, now time.Time) error {
	return w.st.inTx(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, w.st.q(`SELECT `+roundCols+` FROM rounds WHERE kind = ? AND status = ? AND reported = 0 AND finished_at > ? ORDER BY id LIMIT 50`), wire.KindScan, statusDone, dbTime(now.Add(-reportBack)))
		rs, err := each(rows, err, readRound)
		if err != nil || len(rs) == 0 {
			return err
		}
		open, err := w.st.openCounts(ctx, tx, now)
		if err != nil {
			return err
		}
		for _, r := range rs {
			c := open[r.TargetID]
			v := report.ValidaRound{Target: r.Target, At: r.Finished, Trigger: "manual", Valid: r.Valid, Reason: r.Reason, Seconds: r.Seconds, Requests: r.Requests, New: r.New, Resolved: r.Gone,
				Open: c.Total(), BySeverity: map[string]int{"critical": c.Critical, "high": c.High, "medium": c.Medium, "low": c.Low}}
			if r.Scheduled() {
				v.Trigger = bySchedule
			}
			t, err := readTarget(tx.QueryRowContext(ctx, w.st.q(`SELECT `+targetCols+` FROM targets WHERE id = ?`), r.TargetID))
			if err != nil && !errors.Is(err, errNotFound) {
				return err
			}
			if next, ok := t.slot(now, w.config().location(), 1); ok && t.Enabled {
				next = next.UTC()
				v.Next = &next
			}
			data, err := json.Marshal(v)
			if err != nil {
				return err
			}
			if err := (&report.Store{DB: w.st.db}).Enqueue(ctx, tx, report.Item{Kind: report.KindValidaRound, Key: fmt.Sprintf("%s/%d", r.Target, r.ID), At: v.At, Data: data}); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, w.st.q(`UPDATE rounds SET reported = 1 WHERE id = ?`), r.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

// pulse is the worker's own check for the headless health: alive within three ticks.
func (w *worker) pulse() error {
	seen, err := w.st.jobs.WorkerLastSeen()
	if err != nil {
		return errors.New("database unavailable")
	}
	if w.now().Sub(seen) > 3*workerTick {
		return errors.New("the worker has not ticked recently")
	}
	return nil
}
