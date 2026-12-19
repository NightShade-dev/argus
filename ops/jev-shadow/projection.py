"""Read numeric, bounded incident features over SSH. No raw fields leave ClickHouse."""

import hashlib
import hmac
import json
import re
import shlex
import subprocess
from dataclasses import dataclass

# Only this reviewed, public vocabulary can reach a model. An unknown rule, a
# changed scenario or a new severity must be reviewed before it is eligible.
TITLES = {
    'agent-080': 'Repeated outbound network denials for an agent',
    'agent-081': 'Burst of failed API authorizations for an agent',
    'auth-030': 'Repeated SSH authentication failures on a host',
    'auth-031': 'Repeated SSH login failures from one address',
    'auth-032': 'Multiple failed logins to a management interface',
    'auth-033': 'Repeated network storage login failures',
    'c2-015': 'Possible DNS tunnel',
    'c2-016': 'Periodic outbound connections to an external host',
    'c2-017': 'Non-DNS traffic on port 53',
    'cicd-007': 'A CI job printed a secret',
    'cred-004': 'Access to authentication process memory from a temporary directory',
    'file-091': 'File name associated with an ARTEX assessment',
    'fim-021': 'Administrative privilege configuration changed on multiple hosts',
    'imp-090': 'One account deleting or renaming many files on network storage',
    'k8s-011': 'Kubernetes cluster-wide admin privileges granted',
    'lateral-002': 'Service account reaching multiple SMB servers',
    'net-070': 'Inbound port scan',
    'net-071': 'Inbound scan across multiple hosts',
    'net-072': 'Repeated inbound attempts on administration or database ports',
    'net-073': 'Multiple inbound attempts blocked by the firewall',
    'net-074': 'Repeated login failures on a published service',
    'net-075': 'Path scanning on a published service',
    'net-076': 'Published service accessed from an unexpected country',
    'net-077': 'User session from an unexpected country',
    'net-078': 'Published service received traffic from a listed address',
    'net-079': 'Web request contained an ARTEX marker',
    'net-080': 'Multiple denied web requests matching a possible assessment',
    'net-081': 'Several client families received denials from one source',
    'net-082': 'Claim of authorized assessment in a web request, unverified',
    'ops-040': 'A security monitoring agent went silent',
    'ops-060': 'Host disk use above 90 percent',
    'ops-061': 'Host stopped sending telemetry',
    'ops-062': 'Telemetry database disk almost full',
    'ops-063': 'Identity alias changes above policy',
    'ops-064': 'Identity alias from an untrusted source',
    'ops-065': 'Network storage failure',
    'ops-066': 'Collector cannot write to the telemetry database',
    'ops-067': 'Source clock ahead of the collector',
    'ops-068': 'Rule file rejected by the engine',
    'ops-069': 'Detection engine restart loop',
    'waf-050': 'Burst of web attacks from one source',
    'waf-051': 'Web scanner reaching multiple hosts',
    'waf-052': 'Attack reached the application and server returned an error',
    'waf-053': 'High anomaly score for possible code execution or file inclusion',
}
RULES = tuple('a41c-' + key for key in TITLES)
OPS = frozenset(f'a41c-ops-{n:03}' for n in range(60, 70))
LEVELS = ('low', 'medium', 'high', 'critical')
COUNTS = ('one', '2-9', '10-49', '50-199', '200-999', '1000 or more')
DURATIONS = (
    'under 10 seconds',
    'under a minute',
    '1-5 minutes',
    '5-30 minutes',
    '30 minutes or more',
)
SOURCES = ('unknown', 'one', 'two', 'at least three')
WINDOW = 6 * 3600
MAX_ROWS = 5000
LABEL_ROWS = 60000
DIGEST = "lower(hex(SHA256(concat('argus-shadow-v1:', incident_id))))"


class SourceError(Exception):
    pass


def private_id(digest, salt):
    if not isinstance(digest, str) or not re.fullmatch('[a-f0-9]{64}', digest):
        raise SourceError('invalid identifier')
    return hmac.digest(salt, bytes.fromhex(digest), hashlib.sha256).hex()


@dataclass(frozen=True)
class Case:
    key: str
    created: int
    pii: int
    rule: int
    ops: int
    level: int
    volume: int
    duration: int
    sources: int
    decided: int

    def skip(self):
        if self.pii != 0:
            return 'pii'
        if self.decided != 0:
            return 'prior_label'
        if not 1 <= self.rule <= len(RULES) or not 1 <= self.level <= len(LEVELS):
            return 'unknown'
        if (RULES[self.rule - 1] in OPS) != bool(self.ops):
            return 'unknown'
        return None

    def task(self):
        return 'ops_act_now' if self.ops else 'escalate'

    def state(self):
        if self.skip():
            raise ValueError('ineligible case')
        if any(
            type(n) is not int or n < 0 or n >= size
            for n, size in (
                (self.volume, len(COUNTS)),
                (self.duration, len(DURATIONS)),
                (self.sources, len(SOURCES)),
            )
        ):
            raise ValueError('unknown feature')
        title = TITLES[RULES[self.rule - 1][5:]]
        return (
            f'Signal: {title}.\nSeverity: {LEVELS[self.level - 1]}.\n'
            f'Events: {COUNTS[self.volume]}. Duration: {DURATIONS[self.duration]}. '
            f'Distinct telemetry sources: {SOURCES[self.sources]}.\n'
            'Only the initial detection is available. The outcome is unknown.'
        )


def parse_case(row, salt, start, end):
    if not isinstance(row, list) or len(row) != 10 or any(type(i) is not int for i in row[1:]):
        raise SourceError('invalid case')
    case = Case(private_id(row[0], salt), *row[1:])
    if not start <= case.created <= end or any(
        not 0 <= val <= limit
        for val, limit in zip(row[2:], (1, len(RULES), 1, 4, 5, 4, 3, 1), strict=True)
    ):
        raise SourceError('case outside contract')
    return case


def case_sql(start, end):
    if type(start) is not int or type(end) is not int or not 0 < start <= end <= start + WINDOW:
        raise ValueError('invalid read interval')
    ids = ','.join(repr(k) for k in RULES)
    # Select all versions of a candidate ID before deciding on PII and age.
    # DISTINCT: unmerged ReplacingMergeTree versions must not inflate the IN sets.
    # No arbitrary strings, free text, event chains or network attributes in the projection.
    return f"""
    WITH (updated_at, event_count, last_ts) AS ver
    SELECT {DIGEST}, toUnixTimestamp(min(created_at)),
      toUInt8(max(pii) != 0),
      toUInt8(if(max(pii) != 0 OR uniqExact(rule_id) != 1, 0,
         indexOf([{ids}],any(rule_id)))),
      toUInt8(argMax(arrayExists(t -> startsWith(t,'ops.'), tags),ver)),
      toUInt8(indexOf(['low','medium','high','critical'],argMax(toString(level),ver))),
      toUInt8(arrayCount(n -> argMax(event_count,ver) >= n,[2,10,50,200,1000])),
      toUInt8(arrayCount(n -> argMax(dateDiff('second', first_ts, last_ts),ver) >= n,[10,60,300,1800])),
      toUInt8(least(3,argMax(length(arrayDistinct(sources)),ver))),
      toUInt8(incident_id IN (SELECT DISTINCT incident_id FROM argus.incident_state_events
              WHERE changed_at >= toDateTime({start}) AND labeled_by_human))
    FROM argus.incidents WHERE incident_id IN
      (SELECT DISTINCT incident_id FROM argus.incidents
       WHERE created_at BETWEEN toDateTime({start}) AND toDateTime({end}))
    GROUP BY incident_id HAVING min(created_at) BETWEEN toDateTime({start}) AND toDateTime({end})
    ORDER BY min(created_at), incident_id
    LIMIT {MAX_ROWS}
    FORMAT JSONCompactEachRow"""


def label_sql(start):
    if type(start) is not int or start < 1:
        raise ValueError('invalid label window')
    # Only the most recent transition of any kind is authoritative, as in incidents_current:
    # take and assign also reopen a case, and a reopened case loses its label.
    return f"""
    SELECT {DIGEST}, toUInt32(toUnixTimestamp(changed_at)),
       ifNull(toUInt8(escalate),2), ifNull(toUInt8(ops_act_now),2)
    FROM (SELECT incident_id, changed_at, status, kind, blind, labeled_by_human, escalate, ops_act_now
          FROM argus.incident_state_events
          WHERE changed_at >= toDateTime({start})
          ORDER BY incident_id,revision DESC,changed_at DESC,event_id DESC LIMIT 1 BY incident_id)
    WHERE status IN ('closed','false_positive') AND kind='status' AND blind AND labeled_by_human
    LIMIT {LABEL_ROWS + 1}
    FORMAT JSONCompactEachRow"""


def parse_label(row, salt):
    if (
        not isinstance(row, list)
        or len(row) != 4
        or any(type(n) is not int for n in row[1:])
        or any(n not in (0, 1, 2) for n in row[2:])
    ):
        raise SourceError('invalid label')
    return private_id(row[0], salt), *row[1:]


class Source:
    def __init__(self, host):
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,126}', host):
            raise ValueError('invalid SSH alias')
        self.host = host

    def _select(self, sql, limit):
        remote = (
            'cd /opt/argus && sudo -n /usr/bin/docker compose exec -T clickhouse '
            'clickhouse-client --readonly=1 --max_threads=1 --max_memory_usage=268435456 '
            '--max_execution_time=15 --result_overflow_mode=throw '
            f'--max_result_rows={limit} --max_result_bytes=8388608 --query ' + shlex.quote(sql)
        )
        opts = [
            'BatchMode=yes',
            'ConnectTimeout=8',
            'StrictHostKeyChecking=yes',
            'IdentityAgent=none',
            'ForwardAgent=no',
            'ClearAllForwardings=yes',
            'ControlMaster=no',
            'ControlPath=none',
            'PermitLocalCommand=no',
        ]
        args = ['/usr/bin/ssh', '-T'] + [s for opt in opts for s in ('-o', opt)]
        try:
            result = subprocess.run(
                args + [self.host, remote],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=28,
                check=True,
            )
            rows = [json.loads(line) for line in result.stdout.splitlines()]
        except (ValueError, OSError, subprocess.SubprocessError) as exc:
            raise SourceError('source unavailable') from exc
        if len(rows) > limit:
            raise SourceError('oversized result')
        return rows

    def cases(self, salt, start, end):
        return [
            parse_case(r, salt, start, end) for r in self._select(case_sql(start, end), MAX_ROWS)
        ]

    def labels(self, salt, start):
        return [parse_label(r, salt) for r in self._select(label_sql(start), LABEL_ROWS)]
