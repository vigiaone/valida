package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gitlab.gutocarvalho.net/open/base/goweb/confkit"
)

func TestEnv(t *testing.T) {
	for _, k := range []string{"LISTEN", "DATA_DIR", "DB", "CONFIG"} {
		t.Setenv(envPrefix+"_"+k, "")
	}
	e, err := loadEnv()
	if err != nil || e.listen != ":8080" || e.dataDir != "data" || e.db != filepath.Join("data", appName+".db") || e.config != "" {
		t.Fatalf("defaults: %+v %v", e, err)
	}
	t.Setenv(envPrefix+"_LISTEN", "8080")
	if _, err := loadEnv(); err == nil {
		t.Fatal("a bad listen address was accepted")
	}
}

func TestConfigFile(t *testing.T) {
	c := defaultConfig()
	if c.Lang != "en" || c.Family != defaultFamily || c.live().window != (window{60, 360}) || c.live().maxRate != 20 || c.TimeZone != "America/Sao_Paulo" || c.Auth != nil {
		t.Fatalf("defaults: %+v", c)
	}
	example, err := os.ReadFile("config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseConfig(example); err != nil {
		t.Fatalf("config.example.yaml: %v", err)
	}
	for body, want := range map[string]string{
		"langg: pt\n":                       "langg", // unknown key: strict
		"lang: fr\n":                        "lang",  // checked value
		"base_url: http://x.example\n":      "https", // the cookies are Secure
		"scan: {max_rate: 5}\nscan2: 1\n":   "scan2", // unknown key at the top
		"scan: {rate: 3}\n":                 "rate",  // unknown key at depth
		"scan: {max_rate: 1000}\n":          "scan.max_rate",
		"scan: {window: \"06:00\"}\n":       "scan.window",
		"scan: {window: \"06:00-06:00\"}\n": "scan.window",
		"targets: {domains: [\"*\"]}\n":     "targets.domains",
		"targets: {internal: [10.0.0.1]}\n": "targets.internal",
		"scanner: {url: valida:8080}\n":     "scanner.url",
		"timezone: Mars/Base\n":             "timezone",      // a real zone
		"lang: en\n---\nlang: pt\n":         "more than one", // one document
		"scan: {max_rate: hunter2}\n":       "into int",      // a wrong type, without echoing the value
	} {
		_, err := parseConfig([]byte(body))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want an error naming %q", body, err, want)
		}
		if err != nil && strings.Contains(err.Error(), "hunter2") {
			t.Errorf("the error echoes a value: %v", err)
		}
	}
}

// TestRetiredEnvRefused: a variable that held a setting stops the start (the panel, the worker
// and the CLI all begin with loadEnv), naming the variable and its file key, never the value.
func TestRetiredEnvRefused(t *testing.T) {
	for _, k := range bootstrapEnv {
		t.Setenv(envPrefix+"_"+k, "")
	}
	for _, r := range retiredEnv {
		t.Setenv(envPrefix+"_"+r.name, "")
	}
	if _, err := loadEnv(); err != nil {
		t.Fatalf("no former setting set: %v", err)
	}
	for _, r := range retiredEnv {
		t.Run(r.name, func(t *testing.T) {
			t.Setenv(envPrefix+"_"+r.name, "hunter2-value")
			_, err := loadEnv()
			if err == nil {
				t.Fatalf("%s_%s was accepted", envPrefix, r.name)
			}
			msg := err.Error()
			if !strings.Contains(msg, envPrefix+"_"+r.name+" ") || !strings.Contains(msg, r.key) || strings.Contains(msg, "hunter2") {
				t.Errorf("%v: want the variable and %q, without the value", err, r.key)
			}
		})
	}
	// the secrets and a variable a provider names stay allowed
	t.Setenv(envPrefix+"_SECRET", strings.Repeat("s", 32))
	t.Setenv(envPrefix+"_BOLHA_CLIENT_ID", "id")
	t.Setenv(envPrefix+"_CLIENT_SECRET", "secret")
	if _, err := loadEnv(); err != nil {
		t.Fatalf("a secret was refused: %v", err)
	}
}

// TestEnvKeys: a *_env key names a variable of its own: never one of the app's fixed ones
// (bootstrap, secrets, former settings) and never the one another key names.
func TestEnvKeys(t *testing.T) {
	provider := func(id, idEnv, secretEnv string) string {
		return "    - {id: " + id + ", type: mastodon, instance: https://m.example, client_id_env: " + idEnv + ", client_secret_env: " + secretEnv + "}\n"
	}
	head := "auth:\n  providers:\n"
	ok := head + provider("a", "VALIDA_A_CLIENT_ID", "VALIDA_A_CLIENT_SECRET") + provider("b", "B_ID", "B_SECRET")
	if _, err := parseConfig([]byte(ok)); err != nil {
		t.Fatalf("names of their own: %v", err)
	}
	for _, tc := range []struct{ body, want string }{
		{head + provider("a", envPrefix+"_DB", "S"), "auth.providers[0].client_id_env: " + envPrefix + "_DB is"},
		{head + provider("a", "I", envPrefix+"_SECRET"), "auth.providers[0].client_secret_env: " + envPrefix + "_SECRET is"},
		{head + provider("a", envPrefix+"_AUTH_KEY", "S"), envPrefix + "_AUTH_KEY is"},
		{head + provider("a", envPrefix+"_CONFIG", "S"), envPrefix + "_CONFIG is"},
		{head + provider("a", envPrefix+"_BASE_URL", "S"), envPrefix + "_BASE_URL is"}, // a former setting
		{head + provider("a", "SAME", "SAME"), "auth.providers[0].client_secret_env: names the same variable as auth.providers[0].client_id_env"},
		{head + provider("a", "I", "S") + provider("b", "I", "T"), "auth.providers[1].client_id_env: names the same variable as auth.providers[0].client_id_env"},
	} {
		_, err := parseConfig([]byte(tc.body))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: %v, want %q", tc.body, err, tc.want)
		}
	}
}

// TestSettingsFromFileOnly: what the file holds is not read from the environment (only the
// listen address, the data, the database, the file's path and the secrets are). loadEnv refuses
// such variables at start; authEnv hides them as well, which this checks.
func TestSettingsFromFileOnly(t *testing.T) {
	setSecrets(t)
	t.Setenv(envPrefix+"_BASE_URL", "https://from-env.example")
	t.Setenv(envPrefix+"_AUTH", "mastodon")
	t.Setenv(envPrefix+"_TOTP_LEVEL", "off")
	c, _ := parseConfig([]byte("base_url: https://from-file.example\n"))
	ac, err := authConfig(c, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l, ok := localProvider(ac)
	if ac.BaseURL != "https://from-file.example" || !ok || ac.App != appName {
		t.Fatalf("base %q, local %v, app %q", ac.BaseURL, ok, ac.App)
	}
	if l.RequireTOTP.String() != "admin" {
		t.Errorf("TOTP level came from the environment: %v", l.RequireTOTP)
	}
	if _, err := authConfig(defaultConfig(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "base_url") {
		t.Errorf("no base_url: %v", err)
	}
}

// TestAuthSection: the providers come from the file's auth section; a local provider keeps the
// file's id, and a broken section stops the start with a message about the file.
func TestAuthSection(t *testing.T) {
	setSecrets(t)
	c, err := parseConfig([]byte("base_url: https://x.example\nauth:\n  session_ttl: 2h\n  providers:\n    - {id: team, type: local, label: Team, totp_level: \"off\"}\n"))
	if err != nil {
		t.Fatal(err)
	}
	ac, err := authConfig(c, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l, ok := localProvider(ac)
	if !ok || l.ID != "team" || ac.SessionTTL.Hours() != 2 {
		t.Fatalf("local %v %+v, ttl %v", ok, l, ac.SessionTTL)
	}
	if len(l.TrustedProxies) != 0 {
		t.Fatal("proxies out of nowhere")
	}
	c, _ = parseConfig([]byte("base_url: https://x.example\ntrusted_proxies: [172.16.0.0/12]\nauth:\n  providers:\n    - {id: team, type: local}\n"))
	ac, err = authConfig(c, t.TempDir())
	if l, _ := localProvider(ac); err != nil || len(l.TrustedProxies) != 1 || l.TrustedProxies[0].String() != "172.16.0.0/12" {
		t.Fatalf("the file's trusted_proxies did not reach the local accounts: %v", err)
	}
	c, _ = parseConfig([]byte("base_url: https://x.example\nauth:\n  providers:\n    - {id: bolha, type: mastodon, instance: http://plain.example}\n"))
	_, err = authConfig(c, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "the config file") || strings.Contains(err.Error(), os.TempDir()) {
		t.Fatalf("a bad section: %v", err)
	}
}

// TestReload: a changed file is taken (the live settings at once), a broken one refused, and a
// restart on a broken file starts on the last good copy, sign-in included.
func TestReload(t *testing.T) {
	setSecrets(t)
	dir := t.TempDir()
	st, err := openStore(testDB(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	path := filepath.Join(dir, appName+".yaml")
	good := "base_url: https://x.example\nlang: pt\nauth:\n  providers:\n    - {id: team, type: local}\n"
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(good)
	lg := confkit.DBLastGood{DB: st.db}
	rl, c, err := openConfig(path, lg)
	if err != nil || c.Lang != "pt" {
		t.Fatalf("first load: %v %+v", err, c)
	}
	ac, err := authConfig(c, dir)
	if err != nil {
		t.Fatal(err)
	}
	tmpl, _ := parseTemplates()
	s, err := newServer(envConfig{dataDir: dir}, c, ac, apiTokens(dir, c), st, tmpl)
	if err != nil {
		t.Fatal(err)
	}
	write(strings.Replace(good, "lang: pt", "lang: en\nscan: {max_rate: 42}", 1))
	if changed, err := rl.Check(); !changed || err != nil {
		t.Fatalf("change: %v %v", changed, err)
	}
	next, _ := rl.Current()
	s.apply(next)
	if got := s.settings(); got.lang != "en" || got.maxRate != 42 {
		t.Fatalf("live settings: %+v", got)
	}
	write("lang: [broken\n")
	if _, err := rl.Check(); err == nil {
		t.Fatal("a broken file was taken")
	}
	if cur, _ := rl.Current(); cur.Scan.MaxRate != 42 {
		t.Fatal("the good config did not stay")
	}
	// restart with the file still broken
	_, c2, err := openConfig(path, lg)
	if err != nil || c2.Scan.MaxRate != 42 {
		t.Fatalf("restart on the last good copy: %v %+v", err, c2)
	}
	ac2, err := authConfig(c2, dir)
	if l, ok := localProvider(ac2); err != nil || !ok || l.ID != "team" {
		t.Fatalf("sign-in from the last good copy: %v", err)
	}
}
