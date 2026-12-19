"""One typed decision from OpenRouter. No tools, free-form outputs, redirects or retries."""

import http.client
import json
import math
import os
import re
import ssl
import stat
import time
from dataclasses import dataclass
from decimal import ROUND_HALF_EVEN, Decimal

from projection import Case

HOST = 'openrouter.ai'
ROUTE = '/api/v1/decisions'
MODEL = 'typesafe/jev-1.13'
REVISION = re.compile(r'typesafe/jev-1\.13-[0-9]{8}')
PROVIDER = 'typesafe/zdr'
NANO_PER_TOKEN = 42
# Much more than a fixed question and a state of at most 512 bytes.
RESERVATION = 250_000  # USD 0.00025 in billionths of a dollar
QUESTIONS = {
    'escalate': {
        'type': 'noul',
        'instructions': 'This incident needs escalation to a senior analyst or the system owner',
        'criteria': {'true': 'Needs escalation', 'false': 'The on-call analyst can close it alone'},
    },
    'ops_act_now': {
        'type': 'noul',
        'instructions': 'Someone has to act on this alert right now',
        'criteria': {'true': 'Act now', 'false': 'Can wait or needs no action'},
    },
}


class Rejected(Exception):
    """An explicit rejection, with no inference. Retry only after a cooldown."""

    def __init__(self, status):
        self.status = status
        super().__init__('provider rejected the request')


class Invalid(Exception):
    pass


class NotSent(Exception):
    """Failed before any byte of the request left this machine. Nothing was billed."""


# A rejection with these statuses is final for the case: a retry gets the same answer.
TERMINAL = frozenset({400, 404, 422})
# Refresh the catalog approval early, so that it cannot expire between prepare() and decide().
APPROVAL_MARGIN = 120


@dataclass(frozen=True)
class Decision:
    revision: str
    probability: float
    tokens_in: int
    tokens_out: int
    nanos: int
    latency_ms: int


def read_key(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        info = os.fstat(fd)
        if not (
            stat.S_ISREG(info.st_mode)
            and info.st_uid == os.getuid()
            and info.st_nlink == 1
            and not info.st_mode & 0o077
            and info.st_size <= 8192
        ):
            raise Invalid('private key file required')
        m = re.fullmatch(
            rb"""\s*(?:export[ \t]+)?API_KEY\s*=\s*(["']?)(sk-or-v1-[a-zA-Z0-9_-]+)\1\s*""",
            f.read(8193),
        )
        if not m:
            raise Invalid('invalid API key format')
        return m[2].decode('ascii')


def payload(case):
    if type(case) is not Case or case.skip() is not None:
        raise Invalid('ineligible case')
    text = case.state()
    if not text.isascii() or len(text) > 512:
        raise Invalid('state exceeds contract')
    task = case.task()
    return json.dumps(
        {
            'model': MODEL,
            'state': text,
            'questions': {task: QUESTIONS[task]},
            'provider': {
                'only': [PROVIDER],
                'zdr': True,
                'data_collection': 'deny',
                'allow_fallbacks': False,
            },
        },
        allow_nan=False,
        separators=(',', ':'),
    ).encode('ascii')


def parse_decision(result, task, elapsed):
    revision = result['model']
    answers = result['answers']
    if (
        str(result['provider']).lower() != 'typesafe'
        or not REVISION.fullmatch(revision)
        or set(answers) != {task}
        or answers[task]['type'] != 'noul'
    ):
        raise Invalid('unexpected model or answer')
    p = answers[task]['noul']
    if type(p) not in (int, float) or not 0 <= p <= 1:
        raise Invalid('invalid probability')
    usage = result['usage']
    count, output, usd = usage['input_tokens'], usage['output_tokens'], usage['cost']
    if (
        type(count) is not int
        or count < 1
        or type(output) is not int
        or output < 0
        or type(usd) not in (int, float)
        or not math.isfinite(usd)
        or usd < 0
    ):
        raise Invalid('invalid usage')
    nanos = count * NANO_PER_TOKEN
    # The cost is a float: count * 4.2e-8 is rarely exact. Compare in whole billionths.
    billed = (Decimal(str(usd)) * 1_000_000_000).to_integral_value(ROUND_HALF_EVEN)
    if nanos > RESERVATION or billed != nanos:
        raise Invalid('pricing changed')
    return Decision(revision, p, count, output, nanos, elapsed)


def eligible_endpoint(data):
    for entry in data['data']:
        if (
            entry.get('model_id') == MODEL
            and entry.get('tag') == PROVIDER
            and entry.get('provider_name') == 'TypeSafe'
            and entry.get('status') == 0
        ):
            price = entry['pricing']
            return (
                Decimal(str(price['prompt'])) * 1_000_000_000 == NANO_PER_TOKEN
                and Decimal(str(price['completion'])) == 0
                and Decimal(str(price.get('request', 0))) == 0
            )
    return False


class Router:
    def __init__(self, key_file):
        self.key_file = key_file
        self.approved_until = 0

    @staticmethod
    def _request(method, path, headers, body, limit):
        conn = http.client.HTTPSConnection(HOST, timeout=20, context=ssl.create_default_context())
        try:
            try:
                # DNS, TCP and TLS happen here, before the request is written.
                conn.connect()
            except OSError as exc:
                raise NotSent('connection not established') from exc
            conn.request(method, path, body=body, headers=headers)
            reply = conn.getresponse()
            if reply.status in (400, 401, 402, 403, 404, 422, 429):
                raise Rejected(reply.status)
            if reply.status != 200:
                raise Invalid('unexpected HTTP status')
            raw = reply.read(limit + 1)
            if len(raw) > limit:
                raise Invalid('oversized response')
            return json.loads(raw)
        finally:
            conn.close()

    def prepare(self):
        if time.time() >= self.approved_until - APPROVAL_MARGIN:
            data = self._request(
                'GET', '/api/v1/endpoints/zdr', {'Accept': 'application/json'}, None, 8_388_608
            )
            if not eligible_endpoint(data):
                raise Invalid('no matching ZDR route at the configured rate')
            self.approved_until = time.time() + 1800
        read_key(self.key_file)

    def decide(self, case):
        # Local checks raise NotSent: no request has been made, so no fee is possible.
        try:
            body = payload(case)
            if time.time() >= self.approved_until:
                raise Invalid('catalog check required')
            key = read_key(self.key_file)
        except (Invalid, ValueError, OSError) as exc:
            raise NotSent('local check failed') from exc
        headers = {
            'Authorization': 'Bearer ' + key,
            'Content-Type': 'application/json',
            'Accept': 'application/json',
        }
        start = time.monotonic()
        result = self._request('POST', ROUTE, headers, body, 65536)
        return parse_decision(result, case.task(), round((time.monotonic() - start) * 1000))
