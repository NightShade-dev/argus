import json
import os
import re
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

import projection as p
import provider as api
import worker as w
from report import render

NOW = 1_800_000_000
MODEL = 'typesafe/jev-1.13-20260917'
SAMPLE = p.Case('private-key', NOW - 30, 0, p.RULES.index('a41c-net-071') + 1, 0, 2, 1, 2, 1, 0)
DECISION = api.Decision(MODEL, 0.6, 350, 22, 14700, 451)


class Projection(unittest.TestCase):
    def test_only_public_catalog(self):
        rules = {}
        root = Path(__file__).resolve().parents[2] / 'rules'
        for file in root.rglob('*.yml'):
            data = file.read_text()
            m = re.search(r'^id:\s*([\w-]+)', data, re.MULTILINE)
            if m:
                tags = re.search(r'^tags:\s*([^\n]+)', data, re.MULTILINE)
                rules[m[1]] = bool(tags and 'ops.' in tags[1])
        self.assertTrue(set(p.RULES) <= rules.keys())
        for i, rid in enumerate(p.RULES, 1):
            case = replace(SAMPLE, rule=i, ops=int(rules[rid]))
            body = json.loads(api.payload(case))
            self.assertNotIn(rid, body['state'])
            self.assertEqual(list(body['questions']), ['ops_act_now' if rules[rid] else 'escalate'])

    def test_no_ids_or_times_on_wire(self):
        body = api.payload(SAMPLE)
        self.assertEqual(body, api.payload(replace(SAMPLE, key='user@example.test', created=0)))
        self.assertNotIn(b'private-key', body)
        self.assertNotIn(b'@', body)
        msg = json.loads(body)
        self.assertEqual(set(msg), {'model', 'provider', 'state', 'questions'})
        self.assertEqual(msg['model'], 'typesafe/jev-1.13')
        self.assertEqual(
            msg['provider'],
            {
                'zdr': True,
                'only': ['typesafe/zdr'],
                'data_collection': 'deny',
                'allow_fallbacks': False,
            },
        )
        self.assertEqual(msg['questions']['escalate']['type'], 'noul')

    def test_declines_before_constructing_payload(self):
        for change in (
            {'pii': 1},
            {'rule': 0},
            {'rule': 999},
            {'level': 0},
            {'decided': 1},
            {'ops': 1},
            {'sources': -1},
            {'volume': 6},
            {'duration': 7},
        ):
            with self.subTest(**change), self.assertRaises((ValueError, api.Invalid)):
                api.payload(replace(SAMPLE, **change))

    def test_compact_row_contract(self):
        row = ['a' * 64, NOW, 0, 1, 0, 1, 2, 3, 0, 0]
        a = p.parse_case(row, b'a', NOW - 1, NOW)
        b = p.parse_case(row, b'b', NOW - 1, NOW)
        self.assertNotEqual(a.key, b.key)
        self.assertNotEqual(a.key, row[0])
        for bad in (
            row[:-1],
            row + ['user'],
            ['x'] + row[1:],
            row[:1] + [NOW - 10] + row[2:],
            row[:2] + [None] + row[3:],
            row[:2] + [False] + row[3:],
            row[:-1] + [3],
        ):
            with self.assertRaises(p.SourceError):
                p.parse_case(bad, b'a', NOW - 1, NOW)

    def test_source_can_only_read(self):
        for host in ('-proxy', 'a;b', 'user@host', 'host\n'):
            with self.assertRaises(ValueError):
                p.Source(host)
        for start in ('1; select 1', True, -4):
            with self.assertRaises(ValueError):
                p.case_sql(start, NOW)
        with patch.object(p.subprocess, 'run', return_value=Mock(stdout=b'')) as call:
            src = p.Source('argus-test')
            src.cases(b'key', NOW - 300, NOW)
            src.labels(b'key', NOW - 300)
            for args in call.call_args_list:
                cmd = args.args[0]
                self.assertEqual(cmd[-2], 'argus-test')
                self.assertIn('StrictHostKeyChecking=yes', cmd)
                self.assertIn('ClearAllForwardings=yes', cmd)
                self.assertIn('--readonly=1', cmd[-1])
                self.assertNotRegex(
                    cmd[-1],
                    r'(?i)\b(actor_name|node|chain|owner|note|rule_title|comments?|insert|alter|drop|delete)\b',
                )
                self.assertIs(args.kwargs['stdin'], subprocess.DEVNULL)


class Provider(unittest.TestCase):
    def setUp(self):
        self.data = {
            'provider': 'TypeSafe',
            'model': MODEL,
            'answers': {'escalate': {'type': 'noul', 'noul': 0.6}},
            'usage': {'input_tokens': 350, 'output_tokens': 22, 'cost': 0.0000147},
        }

    def test_answer_contract_and_billing(self):
        self.assertEqual(api.parse_decision(self.data, 'escalate', 451), DECISION)
        for change in (
            {'provider': 'other'},
            {'model': 'typesafe/jev-1.14-20261216'},
            {'answers': {}},
            {'answers': {'escalate': {'type': 'noul', 'noul': True}}},
            {'answers': {'escalate': {'type': 'noul', 'noul': float('nan')}}},
            {'usage': {**self.data['usage'], 'cost': 0.01}},
            {'usage': {**self.data['usage'], 'cost': float('nan')}},
        ):
            with self.assertRaises(api.Invalid):
                api.parse_decision({**self.data, **change}, 'escalate', 100)

    def test_no_key_on_catalog_request_or_other_host(self):
        with (
            patch.object(api, 'read_key', return_value='fixture-secret'),
            patch.object(api.Router, '_request') as net,
        ):
            router = api.Router('/unused')
            with self.assertRaises(api.NotSent):
                router.decide(SAMPLE)
            net.assert_not_called()
            endpoint = {
                'model_id': api.MODEL,
                'provider_name': 'TypeSafe',
                'tag': 'typesafe/zdr',
                'pricing': {'prompt': '0.000000042', 'completion': '0'},
                'status': 0,
            }
            for change in (
                {'tag': 'typesafe'},
                {'model_id': 'other'},
                {'status': 1},
                {'pricing': {'prompt': '0.1', 'completion': '0'}},
            ):
                net.return_value = {'data': [{**endpoint, **change}]}
                with self.assertRaises(api.Invalid):
                    router.prepare()
            net.return_value = {'data': [endpoint]}
            router.prepare()
            self.assertNotIn('Authorization', net.call_args.args[2])
            net.return_value = self.data
            self.assertEqual(router.decide(SAMPLE).revision, MODEL)
            self.assertEqual(net.call_args.args[:2], ('POST', '/api/v1/decisions'))
            self.assertNotIn(b'fixture-secret', net.call_args.args[3])

    def test_float_cost_matches_whole_nanos(self):
        # count * 4.2e-8 is not exact as a float for 1062 of 1..5999 tokens.
        for n in (9, 13, 18, 350, 5952):
            usage = {'input_tokens': n, 'output_tokens': 1, 'cost': n * 4.2e-8}
            with self.subTest(n=n):
                result = api.parse_decision({**self.data, 'usage': usage}, 'escalate', 1)
                self.assertEqual(result.nanos, n * 42)
        for cost in (9 * 4.2e-8 + 1e-9, 9 * 4.2e-8 - 1e-9):
            usage = {'input_tokens': 9, 'output_tokens': 1, 'cost': cost}
            with self.assertRaises(api.Invalid):
                api.parse_decision({**self.data, 'usage': usage}, 'escalate', 1)

    def test_connect_failure_is_not_sent(self):
        with patch.object(api.http.client, 'HTTPSConnection') as conn:
            for exc in (OSError('dns'), ConnectionRefusedError(), api.ssl.SSLError()):
                conn.return_value.connect.side_effect = exc
                with self.assertRaises(api.NotSent):
                    api.Router._request('POST', api.ROUTE, {}, b'{}', 65536)
            conn.return_value.request.assert_not_called()
            conn.return_value.connect.side_effect = None
            conn.return_value.request.side_effect = TimeoutError()
            with self.assertRaises(TimeoutError):
                api.Router._request('POST', api.ROUTE, {}, b'{}', 65536)

    def test_catalog_refreshed_before_it_can_expire(self):
        with patch.object(api.Router, '_request') as net, patch.object(api, 'read_key'):
            router = api.Router('/unused')
            router.approved_until = api.time.time() + 30
            net.return_value = {'data': []}
            with self.assertRaises(api.Invalid):
                router.prepare()
            net.assert_called_once()

    def test_redirect_never_followed(self):
        with patch.object(api.http.client, 'HTTPSConnection') as conn:
            reply = conn.return_value.getresponse.return_value
            reply.status = 307
            with self.assertRaises(api.Invalid):
                api.Router._request('POST', api.ROUTE, {}, b'{}', 65536)
            self.assertEqual(conn.call_args.args[0], 'openrouter.ai')
            self.assertEqual(conn.return_value.request.call_count, 1)
            reply.read.assert_not_called()

    def test_private_file(self):
        with tempfile.TemporaryDirectory() as td:
            f = Path(td) / 'test.env'
            f.write_text('API_KEY=sk-or-v1-fixture\n')
            f.chmod(0o644)
            with self.assertRaises(api.Invalid):
                api.read_key(f)
            f.chmod(0o600)
            self.assertEqual(api.read_key(f), 'sk-or-v1-fixture')
            alias = f.with_suffix('.alias')
            alias.symlink_to(f)
            with self.assertRaises(OSError):
                api.read_key(alias)
            f.write_text('API_KEY=$(echo bad)')
            with self.assertRaises(api.Invalid):
                api.read_key(f)


class Ledger(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.folder = Path(self.temp.name)
        self.old = os.umask(0o077)
        self.db = w.open_db(self.folder, NOW - 100)
        self.source = Mock()
        self.source.cases.return_value = [SAMPLE]
        self.source.labels.return_value = []
        self.router = Mock()
        self.router.decide.return_value = DECISION

    def tearDown(self):
        self.db.close()
        os.umask(self.old)
        self.temp.cleanup()

    def tick(self, age=0):
        with patch.object(w.time, 'time', return_value=NOW + age):
            w.tick(self.db, self.source, self.router, NOW + age)
        return w.summary(self.db, NOW + age)

    def restart(self):
        self.db.close()
        self.db = w.open_db(self.folder, NOW + 50)

    def test_starts_forward_only_restarts_without_rebilling(self):
        self.assertEqual(self.tick()['counts'], {'ok': 1})
        self.assertEqual(self.source.cases.call_args.args[1:], (NOW - 99, NOW - w.GRACE))
        self.restart()
        self.assertEqual(self.tick(65)['spend_30d'], 14700)
        self.assertEqual(self.router.decide.call_count, 1)
        self.assertEqual(w.get(self.db, 'since'), NOW - 99)

    def test_pii_unknown_decided_not_scored(self):
        self.source.cases.return_value = [
            replace(SAMPLE, key='pii', pii=1),
            replace(SAMPLE, key='custom', rule=0),
            replace(SAMPLE, key='old', decided=1),
        ]
        self.assertEqual(self.tick()['counts'], {'pii': 1, 'unknown': 1, 'prior_label': 1})
        self.router.prepare.assert_not_called()
        self.router.decide.assert_not_called()

    def test_no_score_or_key_in_report(self):
        data = self.tick()
        text = render(data)
        self.assertNotIn(SAMPLE.key, text + json.dumps(data))
        self.assertNotIn('probability', text + json.dumps(data))
        self.assertNotIn('https://', text)

    def test_ambiguous_request_reserved_not_replayed(self):
        self.router.decide.side_effect = TimeoutError('secret')
        result = self.tick()
        self.assertNotIn('secret', json.dumps(result))
        self.assertEqual(result['counts'], {'uncertain': 1})
        self.assertEqual(result['spend_30d'], 0)
        self.assertEqual(result['reserved_30d'], api.RESERVATION)
        self.restart()
        self.tick(301)
        self.router.decide.assert_called_once()

    def test_crash_inflight(self):
        self.assertTrue(w.reserve(self.db, SAMPLE, NOW))
        self.restart()
        self.assertEqual(self.tick(60)['counts'], {'uncertain': 1})
        self.router.decide.assert_not_called()

    def test_rate_limit_rechecks_pii(self):
        self.router.decide.side_effect = api.Rejected(429)
        self.assertEqual(self.tick()['problem'], 429)
        self.tick(100)
        self.source.cases.return_value = [replace(SAMPLE, pii=1)]
        result = self.tick(302)
        self.assertEqual(result['counts'], {'pii': 1})
        self.assertEqual(result['reserved_30d'], 0)
        self.router.decide.assert_called_once()

    def test_terminal_rejection_closes_case_and_stream_moves_on(self):
        other = replace(SAMPLE, key='next', created=NOW - 20)
        self.source.cases.return_value = [SAMPLE, other]
        self.router.decide.side_effect = [api.Rejected(422), DECISION]
        result = self.tick()
        self.assertEqual((result['problem'], result['counts']), (422, {'rejected': 1}))
        self.assertEqual(result['reserved_30d'], 0)
        self.assertIn('Отклонено OpenRouter без оценки — 1', render(result))
        result = self.tick(1801)
        self.assertEqual(result['counts'], {'rejected': 1, 'ok': 1})
        self.assertEqual(result['cursor'], NOW + 1801 - w.GRACE)
        self.assertEqual(self.router.decide.call_count, 2)

    def test_auth_rejection_retries_same_case(self):
        self.router.decide.side_effect = [api.Rejected(401), DECISION]
        self.assertEqual(self.tick()['counts'], {})
        self.assertEqual(self.tick(1801)['counts'], {'ok': 1})

    def test_not_sent_releases_reservation_and_keeps_case(self):
        self.router.decide.side_effect = [api.NotSent('dns'), DECISION]
        result = self.tick()
        self.assertEqual((result['problem'], result['counts']), (6, {}))
        self.assertEqual(result['reserved_30d'], 0)
        self.assertIn('запрос не отправлен', render(result))
        self.assertEqual(self.tick(301)['counts'], {'ok': 1})

    def test_overfull_second_is_handled_once_and_passed(self):
        second = NOW - 60
        rows = [replace(SAMPLE, key=f'k{i}', created=second) for i in range(6)]
        rows.append(replace(SAMPLE, key='later', created=NOW - 30))

        def limited(salt, start, end):
            return [r for r in rows if start <= r.created <= end][:4]

        self.source.cases.side_effect = limited
        with patch.object(w, 'MAX_ROWS', 4):
            # The first read commits everything before the crowded second.
            self.assertEqual(self.tick()['cursor'], second - 1)
            crowded = self.tick(10)
            self.assertEqual((crowded['problem'], crowded['cursor']), (7, second))
            self.assertEqual(crowded['counts'], {'ok': 4})
            self.assertIn('не поместилась в выборку', render(crowded))
            after = self.tick(20)
        self.assertEqual(after['problem'], 0)
        self.assertEqual(after['counts'], {'ok': 5})
        self.assertEqual(after['truncated'], second)

    def test_limit_has_no_partial_send(self):
        with patch.object(w, 'BUDGET', api.RESERVATION - 1):
            self.assertEqual(self.tick()['problem'], 3)
        self.router.decide.assert_not_called()

    def test_window_resume(self):
        rows = [replace(SAMPLE, key=str(i)) for i in range(w.BATCH + 1)]
        self.source.cases.return_value = rows
        self.assertEqual(self.tick()['backlog'], 1)
        self.assertEqual(self.tick(10)['counts'], {'ok': len(rows)})
        self.assertEqual(self.router.decide.call_count, len(rows))
        self.source.cases.return_value = []
        self.tick(3 * w.DAY)
        start, end = self.source.cases.call_args.args[1:]
        self.assertEqual(start, NOW + 2 * w.DAY)
        self.assertLessEqual(end - start, w.WINDOW)

    def test_publish_only_complete_sets(self):
        rows = [replace(SAMPLE, key=str(i)) for i in range(21)]
        self.source.cases.return_value = rows[:19]
        first = self.tick()
        self.assertNotIn('suggested', first['groups'][0])
        self.source.cases.return_value = rows
        group = self.tick(10)['groups'][0]
        self.assertEqual((group['batch_size'], group['suggested']), (20, 20))

    def test_stop_after_preflight_does_not_make_a_request(self):
        flag = []
        self.router.prepare.side_effect = lambda: flag.append(True)
        w.tick(self.db, self.source, self.router, NOW, lambda: bool(flag))
        self.router.decide.assert_not_called()
        self.assertEqual(w.spend(self.db, NOW), 0)

    def test_batch_boundary_never_splits_duplicated_seconds(self):
        rows = [
            replace(SAMPLE, key=str(i), created=NOW + offset)
            for i, offset in enumerate((-75, -67, -61, -61, -35))
        ]

        def limited(salt, start, end):
            return [r for r in rows if start <= r.created <= end][:4]

        self.source.cases.side_effect = limited
        with patch.object(w, 'MAX_ROWS', 4, create=True):
            first = self.tick()
            self.assertEqual(first['cursor'], NOW - 62)
            self.assertEqual(first['counts'], {'ok': 2})
            self.assertEqual(self.tick(10)['counts'], {'ok': 5})
        self.assertEqual(self.router.decide.call_count, 5)

    def test_unavailable_source_cannot_move_cursor(self):
        self.source.cases.side_effect = p.SourceError('offline')
        result = self.tick()
        self.assertEqual(result['cursor'], 0)
        self.assertEqual(result['problem'], 1)
        self.router.decide.assert_not_called()
        self.source.cases.side_effect = None
        self.assertEqual(self.tick(61)['counts'], {'ok': 1})

    def test_expired_reservations_release_budget(self):
        self.router.decide.side_effect = TimeoutError()
        self.tick()
        self.assertEqual(w.spend(self.db, NOW + 30 * w.DAY), api.RESERVATION)
        self.assertEqual(w.spend(self.db, NOW + 30 * w.DAY + 1), 0)

    def test_label_must_be_later_and_reversible(self):
        self.tick()

        def sync(labels):
            w.sync_labels(self.db, labels, NOW + 90)
            return w.summary(self.db, NOW + 90)['groups'][0]

        self.assertEqual(sync([(SAMPLE.key, NOW, 0, 1)])['labels'], 0)
        self.assertEqual(sync([(SAMPLE.key, NOW + 1, 2, 1)])['labels'], 0)
        self.assertEqual(sync([(SAMPLE.key, NOW + 1, 0, 1)])['extras'], 1)
        self.assertEqual(sync([])['labels'], 0)


if __name__ == '__main__':
    unittest.main()
