package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/devitex-soft/argus/collector/internal/asn"
	"github.com/devitex-soft/argus/collector/internal/reputation"
	"gopkg.in/yaml.v3"
)

func TestReputationConfig(t *testing.T) {
	t.Setenv("IP_REPUTATION_FILE", "")
	t.Setenv("IP_REPUTATION_RELOAD", "0")
	t.Setenv("IP_REPUTATION_MAX_AGE", "bad")
	if db, err := openReputation(t.Context()); db != nil || err != nil {
		t.Fatalf("disabled: %v %v", db, err)
	}
	path := filepath.Join(t.TempDir(), "list")
	if err := os.WriteFile(path, []byte("8.8.8.8\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("IP_REPUTATION_FILE", path)
	if _, err := openReputation(t.Context()); err == nil {
		t.Fatal("invalid max age accepted")
	}
	t.Setenv("IP_REPUTATION_MAX_AGE", "24h")
	if _, err := openReputation(t.Context()); err == nil {
		t.Fatal("invalid interval accepted")
	}
	t.Setenv("IP_REPUTATION_RELOAD", "1m")
	db, err := openReputation(t.Context())
	if err != nil || db.Table() == nil {
		t.Fatalf("no snapshot: %v", err)
	}
	if reputationCheck([]string{path}) != 0 || reputationCheck([]string{path, "--drop"}) != 1 || reputationCheck(nil) != 2 {
		t.Fatal("validator mismatch")
	}
}

func TestReputationComposeEnv(t *testing.T) {
	raw, err := os.ReadFile("../../../docker-compose.yml")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Services map[string]struct {
			Environment map[string]string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"IP_REPUTATION_FILE", "IP_REPUTATION_MAX_AGE", "IP_REPUTATION_RELOAD"} {
		if !strings.HasPrefix(cfg.Services["collector"].Environment[key], "${"+key+":-") {
			t.Errorf("%s not wired", key)
		}
	}
}

func dropTestFeed(cidr string, ts int64) string {
	row := fmt.Sprintf("{\"cidr\":%q}\n", cidr)
	return row + fmt.Sprintf("{\"type\":\"metadata\",\"timestamp\":%d,\"records\":1,\"size\":%d}\n", ts, len(row))
}

func TestReputationUpdateAtomic(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl required for file URL")
	}
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	stamp := time.Now().Add(-time.Minute).Unix()
	v4, v6 := dropTestFeed("8.8.8.0/24", stamp), dropTestFeed("2606:4700::/32", stamp)
	// Use the same binary as the Go tests, invoking the real validator in a subprocess.
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARGUS_TEST_REP_VALIDATOR", bin)
	t.Setenv("COLLECTOR_BIN", write("checker", "#!/bin/sh\nexec \"$ARGUS_TEST_REP_VALIDATOR\" -test.run=^TestRepValidatorHelper$ -- \"$@\"\n"))
	t.Setenv("IP_REPUTATION_MAX_AGE", "72h")
	run := func() error {
		cmd := exec.Command("bash", "../../../scripts/ip-reputation-update.sh", dir, "file://"+filepath.Join(dir, "v4"), "file://"+filepath.Join(dir, "v6"))
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Logf("%s", out)
		}
		return err
	}
	write("v4", v4)
	write("v6", v6)
	if err := run(); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "drop.jsonl")
	check := func() {
		data, err := os.ReadFile(dest)
		if err != nil || string(data) != v4+v6 {
			t.Fatalf("damaged target %v", err)
		}
	}
	check()
	// A second update cannot compare and publish against the same snapshot.
	lock := filepath.Join(dir, ".iprep.lock")
	if err := os.Mkdir(lock, 0700); err != nil {
		t.Fatal(err)
	}
	if run() == nil {
		t.Fatal("parallel update ignored the lock")
	}
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	check()
	// A stale mirror can still fall within MAX_AGE. Keep the new copy on
	// disk, too, so that a collector restart cannot introduce a rollback.
	write("v4", dropTestFeed("1.1.1.0/24", stamp-1))
	write("v6", dropTestFeed("2606:4700::/32", stamp+1))
	if run() == nil {
		t.Fatal("rolled back IPv4 on disk")
	}
	check()
	write("v4", dropTestFeed("1.1.1.0/24", stamp+1))
	write("v6", dropTestFeed("2606:4700::/32", stamp-1))
	if run() == nil {
		t.Fatal("rolled back IPv6 on disk")
	}
	check()
	write("v6", v6)
	if err := run(); err != nil {
		t.Fatal("one family can remain unchanged", err)
	}
	v4 = dropTestFeed("1.1.1.0/24", stamp+1)
	check()
	if err := run(); err != nil {
		t.Fatal("identical published snapshots must be valid", err)
	}
	check()
	write("v6", strings.Split(v6, "\n")[0])
	if run() == nil {
		t.Fatal("accepted incomplete v6")
	}
	check()
	if err := os.Remove(filepath.Join(dir, "v6")); err != nil {
		t.Fatal(err)
	}
	if run() == nil {
		t.Fatal("accepted missing v6")
	}
	check()
	write("v6", v6)
	for _, invalid := range []string{"1.1.1.1\n", "{broken\n"} {
		write("drop.jsonl", invalid)
		if run() == nil {
			t.Fatal("replaced a non-DROP or damaged local file without verification")
		}
		if b, err := os.ReadFile(dest); err != nil || string(b) != invalid {
			t.Fatalf("unexpected replacement: %q, %v", b, err)
		}
	}
	if files, err := filepath.Glob(filepath.Join(dir, ".iprep.*")); err != nil || len(files) != 0 {
		t.Fatalf("stale update files: %v, %v", files, err)
	}
}

func TestRepValidatorHelper(t *testing.T) {
	if os.Getenv("ARGUS_TEST_REP_VALIDATOR") == "" {
		return
	}
	for i, s := range os.Args {
		if s == "--" && i+1 < len(os.Args) && os.Args[i+1] == "reputation-check" {
			os.Exit(reputationCheck(os.Args[i+2:]))
		}
	}
	t.Fatal("wrong invocation")
}

// On shared filesystems Docker can still see the old inode after the host
// has replaced drop.jsonl. Only the unique candidate is safe to bind-mount.
func TestReputationUpdateDockerSeesLatestSnapshot(t *testing.T) {
	dir := t.TempDir()
	script := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// No daemon or locally installed collector is needed.
	for _, name := range []string{"bash", "dirname", "mktemp", "mkdir", "rmdir", "rm", "mv", "chmod", "curl"} {
		p, err := exec.LookPath(name)
		if err != nil {
			t.Skipf("requires %s", name)
		}
		if err = os.Symlink(p, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	bin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("COLLECTOR_BIN", "")
	t.Setenv("ARGUS_TEST_REP_VALIDATOR", bin)
	t.Setenv("IP_REPUTATION_MAX_AGE", "72h")
	t.Setenv("PATH", dir)
	script("docker", `#!/bin/bash
set -eu
case "$1" in
  compose) echo cid ;;
  inspect) echo image ;;
  run)
    while [[ $1 != reputation-check ]]; do
      case "$1" in
        *drop.jsonl:*) echo "stale bind mount" >&2; exit 1 ;;
        *:/check.jsonl:ro) candidate=${1%:/check.jsonl:ro} ;;
        -i) stdin=yes ;;
      esac
      shift
    done
    [[ $2 == /check.jsonl && $3 == --drop ]]
    if [[ $# -gt 3 ]]; then [[ $stdin == yes && $4 == --current && $5 == - ]]; fi
    exec "$ARGUS_TEST_REP_VALIDATOR" -test.run=^TestRepValidatorHelper$ -- "$1" "$candidate" "${@:3}" ;;
  *) exit 2 ;;
esac
`)
	stamp := time.Now().Add(-time.Minute).Unix()
	for i, delta := range []int64{0, 1, 0} {
		v4 := script("v4", dropTestFeed("8.8.8.0/24", stamp))
		v6 := script("v6", dropTestFeed("2606:4700::/32", stamp+delta))
		cmd := exec.Command("bash", "../../../scripts/ip-reputation-update.sh", dir, "file://"+v4, "file://"+v6)
		out, err := cmd.CombinedOutput()
		if i < 2 {
			if err != nil {
				t.Fatalf("Docker validation failed: %v: %s", err, out)
			}
			continue
		}
		if err == nil || !strings.Contains(string(out), "более свежий") {
			t.Fatalf("unexpected failure: %s", out)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "drop.jsonl")); err != nil ||
		string(b) != dropTestFeed("8.8.8.0/24", stamp)+dropTestFeed("2606:4700::/32", stamp+1) {
		t.Fatalf("wrong snapshot after update: %v %q", err, b)
	}
}

func TestNetworkHealthWithoutLeakingAddresses(t *testing.T) {
	now := time.Now()
	if got := networkHealth(nil, nil, now); got != (networkStatus{"disabled", "disabled"}) {
		t.Fatal(got)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "snapshot")
	a := asn.Open(path, 1)
	db := reputation.Open(t.Context(), path, time.Hour, time.Hour)
	if got := networkHealth(a, db, now); got != (networkStatus{"missing", "missing"}) {
		t.Fatal(got)
	}
	if err := os.WriteFile(path, []byte("1.1.1.1\t1.1.1.1\t123\tAU\tname\n"), 0600); err != nil {
		t.Fatal(err)
	}
	a = asn.Open(path, 1)
	if err := os.WriteFile(path, []byte("1.1.1.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	db = reputation.Open(t.Context(), path, time.Hour, time.Hour)
	if got := networkHealth(a, db, now); got != (networkStatus{"ready", "ready"}) {
		t.Fatal(got)
	}
	got := networkHealth(a, db, now.Add(2*time.Hour))
	if got != (networkStatus{"ready", "stale"}) {
		t.Fatal(got)
	}
	const want = `argus_collector_ip_context_info{database="asn",status="ready"} 1
argus_collector_ip_context_info{database="reputation",status="stale"} 1
`
	if got.prometheus() != want {
		t.Fatal(got.prometheus())
	}
}
