package main

import (
	"bytes"
	"os"
	"slices"
	"strings"
	"testing"

	"gitlab.gutocarvalho.net/open/base/goweb/auth"
	"gitlab.gutocarvalho.net/open/base/goweb/pgkit"
)

// TestMigrations: a later version appends a step; the same database opens, keeps its data (the
// profiles are not seeded twice) and gains the step.
func TestMigrations(t *testing.T) {
	where := testDB(t, t.TempDir())
	st, err := openStore(where)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.deleteProfile(t.Context(), "normal"); err != nil {
		t.Fatal(err)
	}
	sqliteSchema = append(slices.Clone(sqliteSchema), `CREATE TABLE IF NOT EXISTS later (id INTEGER)`)
	pgMigrations = append(slices.Clone(pgMigrations), pgkit.Migration{Name: "app-2", SQL: `CREATE TABLE later (id INTEGER)`})
	t.Cleanup(func() {
		sqliteSchema, pgMigrations = sqliteSchema[:len(sqliteSchema)-1], pgMigrations[:len(pgMigrations)-1]
	})
	st2, err := openStore(where)
	if err != nil {
		t.Fatalf("reopen with a new step: %v", err)
	}
	defer st2.Close()
	if _, err := st2.db.Exec(`INSERT INTO later (id) VALUES (1)`); err != nil {
		t.Fatalf("the new step did not run: %v", err)
	}
	if ps, err := st2.profiles(t.Context()); err != nil || len(ps) != 1 {
		t.Fatalf("profiles after a restart: %v %+v", err, ps)
	}
}

// TestUserCLI: the account commands use the file's local provider (its id included), and
// deleting an account revokes the tokens it made on the web (goweb decision 0015).
func TestUserCLI(t *testing.T) {
	setSecrets(t)
	dir := t.TempDir()
	path := dir + "/" + appName + ".yaml"
	yml := "base_url: https://x.example\nauth:\n  providers:\n    - {id: team, type: local, totp_level: \"off\"}\n"
	if err := writeFile(path, yml); err != nil {
		t.Fatal(err)
	}
	t.Setenv(envPrefix+"_CONFIG", path)
	t.Setenv(envPrefix+"_DATA_DIR", dir)
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := runCLI(args[0], args[1:], strings.NewReader(testPassword+"\n"), &out)
		return out.String(), err
	}
	if _, err := run("user", "add", "ana", "viewer", "--password-stdin"); err != nil {
		t.Fatal(err)
	}
	cfg, _ := parseConfig([]byte(yml))
	tk := apiTokens(dir, cfg)
	if _, _, err := tk.CreateOwned("team:ana", auth.Viewer, "web", 7, []string{"read"}); err != nil {
		t.Fatal(err)
	}
	if _, err := run("user", "delete", "ana"); err != nil {
		t.Fatal(err)
	}
	if toks, _ := tk.Owned("team:ana"); len(toks) != 0 {
		t.Fatalf("the deleted account's tokens survived: %+v", toks)
	}
	out, err := run("token", "add", "bot", "--days", "1", "--scope", scopeTargets)
	if err != nil || !strings.HasPrefix(out, appName+"_") {
		t.Fatalf("token add: %v", err)
	}
	if out, err := run("token", "list"); err != nil || !strings.Contains(out, "bot") {
		t.Fatalf("token list: %v %q", err, out)
	}
}

func writeFile(path, body string) error { return os.WriteFile(path, []byte(body), 0o600) }
