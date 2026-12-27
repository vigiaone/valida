// valida runs nuclei against our own apps, on the day and hour each one asks for, gently enough
// not to bring them down, and keeps what it found. See README.md.
//
//	valida                     the panel and the API (VALIDA_LISTEN)
//	valida worker [--once]     plans the scans (same image, its own container)
//	valida scan                runs them: nuclei, no database (the scanner image)
//	valida user ...            local accounts: add, passwd, level, disable, enable, totp-reset, delete, list
//	valida token ...           API tokens: add <name> [--days N] [--scope targets:write], list, revoke <id>
//	valida -healthcheck        probe the local server (the container healthcheck)
package main

import (
	"context"
	"embed"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
	_ "time/tzdata" // the schedule's zone; distroless has no zoneinfo

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
	"gitlab.gutocarvalho.net/open/base/goweb/logkit"
	"gitlab.gutocarvalho.net/open/base/goweb/release"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed assets
var assetFS embed.FS

// healthURL is where the container healthcheck finds the server. It follows
// VALIDA_LISTEN: a wildcard or empty host means "this machine".
func healthURL(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", err
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz", nil
}

func healthcheck() int {
	u, err := healthURL(getenv("LISTEN", ":8080"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(u) // #nosec G107 -- local health probe, URL built from our own listen address
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "worker":
			logkit.Init(appName+"-worker", version)
			os.Exit(runWorker(os.Args[2:], log.Writer())) // its start errors are JSON lines too
		case "scan":
			logkit.Init(appName+"-scanner", version)
			os.Exit(runScanner(log.Writer()))
		case "user", "token":
			if err := runCLI(os.Args[1], os.Args[2:], os.Stdin, os.Stdout); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		}
	}
	health := flag.Bool("healthcheck", false, "probe the local server and exit (for the container healthcheck)")
	flag.Parse()
	if *health {
		os.Exit(healthcheck())
	}
	logkit.Init(appName, version) // one JSON object per line from here on (goweb decision 0018)
	if err := serve(); err != nil {
		logkit.Fatal(err)
	}
}

// serve runs the panel and the API until SIGINT/SIGTERM.
func serve() error {
	e, err := loadEnv()
	if err != nil {
		return err
	}
	// the database first: the config file's last good copy lives there
	st, err := openStore(e.db)
	if err != nil {
		return err
	}
	defer st.Close()
	rl, cfg, err := openConfig(e.config, confkit.DBLastGood{DB: st.db})
	if err != nil {
		return err
	}
	for _, check := range panelChecks { // optional parts (report.go)
		if err := check(cfg); err != nil {
			return err
		}
	}
	ac, err := authConfig(cfg, e.dataDir)
	if err != nil {
		return err
	}
	tokens := apiTokens(e.dataDir, cfg)
	closeAuth, err := signInDB(e, &ac, tokens)
	if err != nil {
		return err
	}
	defer closeAuth()
	tmpl, err := parseTemplates()
	if err != nil {
		return err
	}
	s, err := newServer(e, cfg, ac, tokens, st, tmpl)
	if err != nil {
		return err
	}
	s.rl = rl
	m := s.newMetrics()
	srv := &http.Server{
		Addr:              e.listen,
		Handler:           m.HTTP(s.routes()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second, // keep every handler's own budget below this
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if rl != nil {
		go rl.Run(ctx, configEvery, s.apply, func(err error) { log.Printf("config: refused, the last good one stays: %v", err) })
	}
	if cfg.Updates.On() {
		s.latest = release.New("open/vigia", appName)
		go s.latest.Run(ctx)
	}
	if err := m.Start(ctx, cfg.Metrics.Listen); err != nil {
		return err
	}
	log.Printf("%s %s listening on %s", appName, version, e.listen)
	if err := s.probes.Serve(ctx, srv); err != nil {
		return err
	}
	return nil
}

// runCLI is `valida user ...` and `valida token ...`. The accounts come from the same sign-in
// config as the server (the file's local provider, its id and users file), and the account
// commands revoke the tokens an account made on the web when it is deleted, disabled or demoted
// (goweb decision 0015). The config file is read as it is now: a broken file is an error here.
func runCLI(cmd string, args []string, stdin io.Reader, stdout io.Writer) error {
	e, err := loadEnv()
	if err != nil {
		return err
	}
	cfg := defaultConfig()
	if e.config != "" {
		b, err := confkit.Read(e.config)
		if err != nil {
			return fmt.Errorf("%s_CONFIG: %v", envPrefix, err)
		}
		if cfg, err = parseConfig(b); err != nil {
			return fmt.Errorf("%s_CONFIG %s: %v", envPrefix, e.config, err)
		}
	}
	if e.authDB == "" {
		if err := os.MkdirAll(e.dataDir, 0o700); err != nil {
			return err
		}
	}
	tokens := apiTokens(e.dataDir, cfg)
	if cmd == "token" {
		closeAuth, err := signInDB(e, &auth.Config{}, tokens)
		if err != nil {
			return err
		}
		defer closeAuth()
		return auth.RunTokenCLI(tokens, args, stdout)
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://cli.invalid" // only the accounts are used here, never the address
	}
	ac, err := authConfig(cfg, e.dataDir)
	if err != nil {
		return err
	}
	closeAuth, err := signInDB(e, &ac, tokens)
	if err != nil {
		return err
	}
	defer closeAuth()
	l, ok := localProvider(ac)
	if !ok {
		return errors.New("no local provider in the config file's auth section: accounts are managed at the provider")
	}
	l.Tokens = tokens
	return l.CLI().Run(args, stdin, stdout)
}
