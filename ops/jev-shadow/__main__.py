"""Execute in isolated mode: python3 -IB ops/jev-shadow/ --help."""

import argparse
import fcntl
import json
import os
import signal
import stat
import tempfile
import threading
import time
from pathlib import Path

from projection import Source
from provider import Router
from report import render
from worker import open_db, summary, tick, update

INTERVAL = 60


def state_dir(folder):
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = folder.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise PermissionError('private state directory required')


def publish(folder, name, content):
    with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=folder, delete=False) as f:
        f.write(content)
    os.replace(f.name, folder / name)


def run(folder, source, router):
    state_dir(folder)
    stopping = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stopping.set())
    with (folder / 'worker.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        db = open_db(folder, int(time.time()))
        try:
            while not stopping.is_set():
                started = time.monotonic()
                now = int(time.time())
                try:
                    tick(db, source, router, now, stopping.is_set)
                except Exception:  # noqa: BLE001 - isolate an entire polling cycle
                    # Only bounded error codes in the operator report, never a body or an exception.
                    update(db, problem=5, retry=now + 120)
                update(db, heartbeat=int(time.time()))
                status = summary(db, int(time.time()))
                publish(folder, 'status.json', json.dumps(status, indent=2) + '\n')
                publish(folder, 'index.html', render(status))
                # Code 7 (an overfull second) is a warning: keep draining the backlog.
                busy = status['backlog'] and status['problem'] in (0, 7)
                wait = 5 if busy else INTERVAL
                stopping.wait(max(1, wait - (time.monotonic() - started)))
        finally:
            db.close()


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description='Read-only Argus shadow comparison with Jev 1.13')
    parser.add_argument('mode', choices=['check', 'run'])
    parser.add_argument('--host', required=True, help='SSH alias of the Argus host')
    parser.add_argument('--state-dir', type=Path, required=True)
    parser.add_argument(
        '--key-file', type=Path, required=True, help='Private API_KEY file, mode 0600'
    )
    parser.add_argument(
        '--enable-cloud', action='store_true', help='Permit billed, anonymous decisions'
    )
    args = parser.parse_args()
    source = Source(args.host)
    router = Router(args.key_file)
    if args.mode == 'check':
        router.prepare()
        now = int(time.time())
        salt = os.urandom(32)
        rows = source.cases(salt, now - 600, now - 15)
        source.labels(salt, now - 600)
        print(f'Read-only OK. {len(rows)} recent cases. Key and ZDR route checked. No inference.')
        return
    if not args.enable_cloud:
        parser.error('run requires --enable-cloud')
    run(args.state_dir, source, router)


if __name__ == '__main__':
    try:
        main()
    except Exception:  # noqa: BLE001 - never emit private traceback data to a service log
        raise SystemExit(
            'Jev shadow stopped. Check local permissions, connection and configuration.'
        ) from None
