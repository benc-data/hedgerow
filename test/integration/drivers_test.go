//go:build integration

package integration

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func python() string {
	if p := os.Getenv("FIELDVEIL_TEST_PYTHON"); p != "" {
		return p
	}
	return "python3"
}

func runDriver(t *testing.T, env []string, name string, args ...string) {
	t.Helper()
	if _, err := exec.LookPath(name); err != nil {
		t.Skipf("%s not installed", name)
	}
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "OK") {
		t.Fatalf("%s %v failed: %v\n%s", name, args, err, out)
	}
}

func TestPGDriverMatrix(t *testing.T) {
	db := newPGDB(t, usersDDL)
	p := startProxy(t, db, proxyOpts{})
	url := "postgresql://app_rw:app_rw@" + p.pgAddr + "/" + db.name

	t.Run("psycopg3_sqlalchemy", func(t *testing.T) {
		if err := exec.Command(python(), "-c", "import psycopg, sqlalchemy").Run(); err != nil {
			t.Skip("psycopg/sqlalchemy not installed (pip install -r demo/requirements.txt)")
		}
		runDriver(t, []string{"PG_URL=" + url}, python(), filepath.Join("drivers", "python", "pg_driver.py"))
	})
	t.Run("node_postgres", func(t *testing.T) {
		if _, err := os.Stat(filepath.Join("drivers", "node", "node_modules", "pg")); err != nil {
			t.Skip("run npm ci in test/integration/drivers/node")
		}
		runDriver(t, []string{"PG_URL=" + url}, "node", filepath.Join("drivers", "node", "pg_driver.mjs"))
	})
	t.Run("psql", func(t *testing.T) {
		if _, err := exec.LookPath("psql"); err != nil {
			t.Skip("psql not installed")
		}
		script := `INSERT INTO users (email, full_name) VALUES ('psql.user@example.com', 'Psql User');
SELECT full_name FROM users WHERE email = 'PSQL.user@example.com';
\set ON_ERROR_STOP 0
SELECT id FROM users WHERE email LIKE 'p%';
SELECT 'O' || 'K' AS result;`
		cmd := exec.Command("psql", "-X", "-At", url+"?sslmode=prefer")
		cmd.Stdin = strings.NewReader(script)
		out, err := cmd.CombinedOutput()
		s := string(out)
		if err != nil || !strings.Contains(s, "Psql User") || !strings.Contains(s, "0A000") && !strings.Contains(s, "LIKE is not supported") || !strings.Contains(s, "OK") {
			t.Fatalf("psql: %v\n%s", err, s)
		}
	})
}
