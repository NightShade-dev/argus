package scripts_test

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestBackupSnapshotCoversSpoolAck(t *testing.T) {
	e := newBackupEnv(t, "")
	e.write(t, filepath.Join(e.root, "queued"), "one event", 0600)
	// Между BACKUP и копированием zip вставка завершилась: collector
	// удалил файл очереди, а shipper продвинул чекпоинт.
	mock := strings.Replace(fakeDocker, `"compose cp")`, `"compose cp")
 mv "$HOME/queued" "$HOME/inserted-after-snapshot"`, 1)
	mock = strings.Replace(mock, `*" tar "*)`, `*" tar "*)
 if [ -f "$HOME/queued" ]; then
   case "$*" in
     *collector-state*) echo "snapshot includes spool" >> "$FAKE_LOG" ;;
     *shipper-state*) echo "snapshot includes old checkpoint" >> "$FAKE_LOG" ;;
   esac
 fi
 `, 1)
	mock = strings.Replace(mock, `*"BACKUP DATABASE"*)`, `*"BACKUP DATABASE"*)
 if [ -f "$HOME/queued" ]; then echo "not yet in DB" >> "$FAKE_LOG";fi`, 1)
	e.write(t, filepath.Join(e.bin, "docker"), mock, 0755)
	out, err := e.run(t, 200*mb, 2*mb, 2*mb)
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	wantFullNewSet(t, e.fresh(t), out)
	trace := e.dockerLog(t)
	before, _, ok := strings.Cut(trace, "not yet in DB")
	if !ok || !strings.Contains(before, "snapshot includes spool") || !strings.Contains(before, "snapshot includes old checkpoint") {
		t.Fatalf("возможен пропуск при подтверждении после снимка БД:\n%s", trace)
	}
}
