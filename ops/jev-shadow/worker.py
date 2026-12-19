"""Private, forward-only shadow ledger. No writes or verdicts in the Argus database."""

import os
import secrets
import sqlite3
import time

from projection import MAX_ROWS, WINDOW, SourceError
from provider import RESERVATION, TERMINAL, NotSent, Rejected

DAY = 86400
BUDGET = 6_000_000_000  # USD 6 per rolling 30 days
RETAIN = 45 * DAY
GRACE = 15
OVERLAP = 300
BATCH = 32


def get(db, key):
    row = db.execute('SELECT value FROM meta WHERE name=?', (key,)).fetchone()
    return int(row[0]) if row else 0


def update(db, **values):
    with db:
        db.executemany('INSERT OR REPLACE INTO meta VALUES (?,?)', values.items())


def open_db(folder, now):
    file = folder / 'ledger.sqlite3'
    if file.is_symlink() or (
        file.exists() and (file.stat().st_mode & 0o077 or file.stat().st_uid != os.getuid())
    ):
        raise PermissionError('private database required')
    db = sqlite3.connect(file, timeout=3)
    db.row_factory = sqlite3.Row
    db.executescript("""
        PRAGMA synchronous = FULL;
        PRAGMA secure_delete = ON;
        CREATE TABLE IF NOT EXISTS meta(name TEXT PRIMARY KEY, value INTEGER);
        CREATE TABLE IF NOT EXISTS local_salt(id INTEGER PRIMARY KEY CHECK(id=1), value BLOB);
        CREATE TABLE IF NOT EXISTS cases(
            hash TEXT PRIMARY KEY, created INTEGER NOT NULL,
            outcome TEXT NOT NULL, task TEXT, sent INTEGER, completed INTEGER,
            model TEXT, probability REAL, tokens_in INTEGER, tokens_out INTEGER,
            nanos INTEGER NOT NULL DEFAULT 0, latency_ms INTEGER, truth INTEGER
        );
        CREATE INDEX IF NOT EXISTS by_sent ON cases(sent);
        CREATE INDEX IF NOT EXISTS by_created ON cases(created);
    """)
    with db:
        db.execute('INSERT OR IGNORE INTO local_salt VALUES (1,?)', (secrets.token_bytes(32),))
        db.execute("INSERT OR IGNORE INTO meta VALUES ('since',?)", (now + 1,))
        # A crash in flight may have incurred a fee. Never send that case again.
        db.execute("UPDATE cases SET outcome='uncertain' WHERE outcome='inflight'")
    return db


def spend(db, now):
    return db.execute(
        'SELECT COALESCE(sum(nanos),0) FROM cases WHERE sent>=?', (now - 30 * DAY,)
    ).fetchone()[0]


def sync_labels(db, labels, now):
    # The database may have corrections and reopenings. Recompute atomically.
    with db:
        db.execute('UPDATE cases SET truth=NULL WHERE truth IS NOT NULL')
        for key, changed, escalate, ops_act_now in labels:
            if changed > now:
                continue
            db.execute(
                """
                UPDATE cases SET truth = NULLIF(CASE WHEN task='escalate' THEN ?
                                                   ELSE ? END, 2)
                WHERE hash=? AND outcome='ok' AND completed < ?""",
                (escalate, ops_act_now, key, changed),
            )
        db.execute("INSERT OR REPLACE INTO meta VALUES ('last_labels',?)", (now,))


def reserve(db, case, now):
    if case.skip():
        raise ValueError('cannot submit ineligible cases')
    with db:
        if spend(db, now) + RESERVATION > BUDGET:
            return False
        db.execute(
            """INSERT INTO cases(hash,created,outcome,task,sent,nanos)
                      VALUES (?,?,'inflight',?,?,?)""",
            (case.key, case.created, case.task(), now, RESERVATION),
        )
    return True


def send(db, router, case, now, stopping):
    # Credentials, route, price and the typed state must all validate first.
    case.state()
    try:
        router.prepare()
    except Exception:  # noqa: BLE001 - any preflight error must disable paid calls
        update(db, problem=2, retry=now + 300)
        return False
    if stopping():
        return False
    if not reserve(db, case, now):
        update(db, problem=3, retry=now + 900)
        return False
    try:
        decision = router.decide(case)
    except NotSent:
        # Nothing left this machine: release the reservation and keep the case for a retry.
        with db:
            db.execute("DELETE FROM cases WHERE hash=? AND outcome='inflight'", (case.key,))
        update(db, problem=6, retry=now + 300)
        return False
    except Rejected as exc:
        # A rejected request did not run inference, so nothing is reserved.
        with db:
            if exc.status in TERMINAL:
                # The same request is rejected again. Close the case so the stream moves on.
                db.execute(
                    """UPDATE cases SET outcome='rejected', nanos=0
                       WHERE hash=? AND outcome='inflight'""",
                    (case.key,),
                )
            else:
                # Re-read all eligibility flags on retry.
                db.execute("DELETE FROM cases WHERE hash=? AND outcome='inflight'", (case.key,))
        delay = 300 if exc.status == 429 else 1800
        update(db, problem=exc.status, retry=now + delay)
        return False
    except Exception:  # noqa: BLE001 - all uncertain outcomes keep the reservation
        # A timeout, malformed response or unexpected bill has an unknown outcome.
        with db:
            db.execute("UPDATE cases SET outcome='uncertain' WHERE hash=?", (case.key,))
        update(db, problem=4, retry=now + 300)
        return False
    finished = int(time.time())
    with db:
        db.execute(
            """UPDATE cases SET outcome='ok', completed=?, model=?, probability=?,
                     tokens_in=?, tokens_out=?, nanos=?, latency_ms=?
                     WHERE hash=? AND outcome='inflight'""",
            (
                finished,
                decision.revision,
                decision.probability,
                decision.tokens_in,
                decision.tokens_out,
                decision.nanos,
                decision.latency_ms,
                case.key,
            ),
        )
    return True


def read_window(source, salt, start, end, cursor):
    """Return (rows, end, truncated). truncated: one second alone filled the page."""
    rows = source.cases(salt, start, end)
    if len(rows) == MAX_ROWS and rows[-1].created <= cursor + 1 and start <= cursor:
        # The overlap alone filled the page. Omit only the already committed interval.
        start = cursor + 1
        if start > end:
            return [], end, False
        rows = source.cases(salt, start, end)
    if len(rows) == MAX_ROWS:
        last = rows[-1].created
        if last <= start:
            # One second holds more than a page. The page is a stable prefix of it, ordered
            # by ID: handle it and move past the second instead of re-reading it forever.
            return rows, last, True
        # Re-read the final second as a whole; the page may contain only part of it.
        end = last - 1
        rows = [r for r in rows if r.created <= end]
    return rows, end, False


def tick(db, source, router, now, stopping=lambda: False):
    since = get(db, 'since')
    salt = db.execute('SELECT value FROM local_salt WHERE id=1').fetchone()[0]
    with db:
        db.execute('DELETE FROM cases WHERE created<?', (now - RETAIN,))
    if now - get(db, 'last_labels') >= 600:
        try:
            sync_labels(db, source.labels(salt, max(since, now - RETAIN)), now)
        except SourceError:
            update(db, label_problem=1)
        else:
            update(db, label_problem=0)
    if stopping() or get(db, 'retry') > now:
        return
    cursor = get(db, 'cursor') or since
    start = max(since, now - DAY, cursor - OVERLAP)
    end = min(now - GRACE, start + WINDOW)
    if end < start:
        return
    try:
        rows, end, truncated = read_window(source, salt, start, end, get(db, 'cursor'))
    except SourceError:
        update(db, problem=1, retry=now + 60)
        return
    if len({r.key for r in rows}) != len(rows):
        raise SourceError('duplicate results')
    update(db, last_read=now, problem=7 if truncated else 0, retry=0)
    if truncated:
        update(db, truncated=end)
    sent = 0
    for case in rows:
        if stopping():
            return
        if db.execute('SELECT 1 FROM cases WHERE hash=?', (case.key,)).fetchone():
            continue
        reason = case.skip()
        if reason:
            with db:
                db.execute(
                    'INSERT INTO cases(hash,created,outcome) VALUES (?,?,?)',
                    (case.key, case.created, reason),
                )
            continue
        if sent >= BATCH:
            # Leave the cursor pinned until all cases in this read have been handled.
            update(db, backlog=1)
            return
        if not send(db, router, case, now, stopping):
            return
        sent += 1
    update(db, cursor=end, backlog=int(end < now - GRACE), last_sync=int(time.time()))


def summary(db, now):
    result = {
        k: get(db, k)
        for k in (
            'since',
            'cursor',
            'last_read',
            'last_sync',
            'last_labels',
            'label_problem',
            'problem',
            'retry',
            'backlog',
            'heartbeat',
            'truncated',
        )
    }
    result.update(budget_nanos=BUDGET, reserved_30d=spend(db, now), retention_days=RETAIN // DAY)
    result['counts'] = dict(db.execute('SELECT outcome,count(*) FROM cases GROUP BY outcome'))
    result['spend_30d'] = db.execute(
        "SELECT coalesce(sum(nanos),0) FROM cases WHERE sent>=? AND outcome='ok'", (now - 30 * DAY,)
    ).fetchone()[0]
    result['last_decision'] = db.execute(
        "SELECT coalesce(max(completed),0) FROM cases WHERE outcome='ok'"
    ).fetchone()[0]
    result['groups'] = [
        dict(r)
        for r in db.execute("""
        SELECT model, task, count(*) AS n, sum(tokens_in) AS tokens,
               round(avg(latency_ms)) AS latency_ms,
               count(truth) AS labels,
               sum(CASE WHEN truth=1 AND probability < 0.5 THEN 1 ELSE 0 END) AS misses,
               sum(CASE WHEN truth=0 AND probability >= 0.5 THEN 1 ELSE 0 END) AS extras,
               sum(CASE WHEN truth=1 THEN 1 ELSE 0 END) AS positives
        FROM cases WHERE outcome='ok' GROUP BY model,task ORDER BY model,task
    """)
    ]
    # Show how often Jev recommends escalation without reporting the latest decision.
    # Publish only aggregates over complete groups of 20, separated by revision and task.
    for group in result['groups']:
        seen = group['n'] // 20 * 20
        group['batch_size'] = seen
        if seen:
            group['suggested'] = db.execute(
                """
                SELECT sum(flag) FROM
                  (SELECT probability >= 0.5 AS flag FROM cases
                   WHERE outcome='ok' AND task=? AND model=?
                   ORDER BY completed,rowid LIMIT ?)
            """,
                (group['task'], group['model'], seen),
            ).fetchone()[0]
    return result
