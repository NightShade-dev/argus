package scripts_test

import (
	"os"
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

// Если tar сначала обойдёт spool, затем S3 сохранит новый батч и курсор,
// в архив может попасть курсор после батча без самого батча.
func TestBackupCursorsBeforeSpool(t *testing.T) {
	e := newBackupEnv(t, "")
	dir := filepath.Join(e.root, "state")
	if err := os.MkdirAll(filepath.Join(dir, "spool"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"yc.cursor", "yc.cursor.partial", ".hidden"} {
		e.write(t, filepath.Join(dir, name), "obj", 0600)
	}
	mock := strings.Replace(fakeDocker, `*" tar "*)`, `*" tar "*)
 case "$*" in
   *collector-state*)
     shift 5
     if [ "$1" = sh ]; then
        sh -ec "$3" sh "$HOME/state" || exit 1
     else
        echo "implicit traversal" >> "$FAKE_LOG"
     fi
     exit 0 ;;
 esac
 `, 1)
	e.write(t, filepath.Join(e.bin, "docker"), mock, 0755)
	e.write(t, filepath.Join(e.bin, "tar"), "#!/bin/sh\necho \"order $*\" >> \"$FAKE_LOG\"\necho archive\n", 0755)
	out, err := e.run(t, 200*mb, 2*mb, 2*mb)
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	_, args, ok := strings.Cut(e.dockerLog(t), "\norder ")
	line, _, _ := strings.Cut(args, "\n")
	if !ok || !strings.HasSuffix(line, " ./spool") || !strings.Contains(line, " ./.hidden ") || !strings.Contains(line, " ./yc.cursor ") || !strings.Contains(line, " ./yc.cursor.partial ") {
		t.Fatalf("курсор должен предшествовать spool, получен порядок %q", line)
	}
}
