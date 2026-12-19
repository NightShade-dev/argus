"""Exercise both projections on an isolated ClickHouse Local, with synthetic records."""

import json
import os
import subprocess
import unittest

from projection import case_sql, label_sql, parse_case, parse_label

START = 1_800_000_000

# In VALUES, integer DateTime64(3) timestamps are milliseconds. DateTime uses seconds.
SCHEMA = """
CREATE DATABASE argus;
CREATE TABLE argus.incidents (
  incident_id String, created_at DateTime, updated_at DateTime, pii UInt8, rule_id String,
  tags Array(String), level LowCardinality(String), sources Array(String), event_count UInt32,
  first_ts DateTime64(3,'UTC'), last_ts DateTime64(3,'UTC')
) ENGINE=Memory;
CREATE TABLE argus.incident_state_events (
  incident_id String, changed_at DateTime64(3,'UTC'), revision UInt64, event_id UInt32,
  status String, kind String, blind Bool, labeled_by_human Bool,
  escalate Nullable(Bool), ops_act_now Nullable(Bool)
) ENGINE=Memory;
INSERT INTO argus.incidents VALUES
('private-0',1799999999,1800000001,0,'a41c-net-071',[],'medium',[],40,1800000000000,1800000001000),
('private-1',1800000001,1800000001,0,'a41c-net-071',[],'medium',['private-source'],20,1800000000000,1800000040000),
('private-1',1800000001,1800000005,0,'a41c-net-071',[],'high',['private-source'],210,1800000000000,1800000130000),
('private-2',1800000002,1800000002,1,'a41c-net-071',[],'medium',[],30,1800000000000,1800000001000),
('private-2',1800000002,1800000007,0,'a41c-net-071',[],'medium',[],80,1800000000000,1800000009000),
('private-3',1800000003,1800000003,0,'private-rule',[],'low',[],1,1800000000000,1800000003000),
('private-4',1800000004,1800000004,0,'a41c-ops-066',['ops.collector'],'high',[],1,1800000000000,1800000002000),
('private-5',1800000005,1800000005,0,'a41c-net-071',[],'medium',[],1,1800000000000,1800000001000);
INSERT INTO argus.incident_state_events VALUES
('private-1',1800000011000,1,1,'closed','auto_close',1,0,0,NULL),
('private-3',1800000012000,1,2,'closed','status',1,0,1,NULL),
('private-5',1800000013000,1,3,'closed','status',1,1,1,NULL),
('private-6',1800000014000,1,4,'closed','status',1,1,1,NULL),
('private-6',1800000015000,2,5,'new','status',0,0,NULL,NULL),
('private-7',1800000016000,1,6,'closed','status',0,1,0,NULL),
('private-8',1800000017000,1,7,'false_positive','status',1,1,NULL,0),
('private-9',1800000018000,1,8,'closed','status',1,1,0,NULL),
('private-9',1800000019000,2,9,'in_progress','take',0,0,NULL,NULL),
('private-a',1800000020000,1,10,'closed','status',1,1,1,NULL),
('private-a',1800000021000,2,11,'waiting_owner','assign',0,0,NULL,NULL);
"""
# Unmerged ReplacingMergeTree versions: many rows per ID, few distinct IDs.
VERSIONS = """
INSERT INTO argus.incidents SELECT 'private-1',1800000001,1800000001+number,0,'a41c-net-071',
  [],'medium',['private-source'],20,1800000000000,1800000040000 FROM numbers(50);
"""


@unittest.skipUnless(os.environ.get('ARGUS_SHADOW_SQL_TEST') == '1', 'requires local Docker')
class Queries(unittest.TestCase):
    def execute(self, query, *limits):
        out = subprocess.check_output(
            [
                'docker',
                'run',
                '--rm',
                '--network=none',
                '--memory=650m',
                '--cpus=1',
                '--entrypoint',
                'clickhouse',
                'clickhouse/clickhouse-server:24.8',
                'local',
                '--max_threads',
                '1',
                *limits,
                '-n',
                '--query',
                SCHEMA + query,
            ],
            timeout=60,
            text=True,
        )
        self.assertNotIn('private-', out)
        return [json.loads(row) for row in out.splitlines()]

    def test_incidents(self):
        rows = self.execute(case_sql(START, START + 9))
        cases = [parse_case(r, b'salt', START, START + 9) for r in rows]
        self.assertEqual(len(cases), 5)
        self.assertEqual([r.skip() for r in cases], [None, 'pii', 'unknown', None, 'prior_label'])
        self.assertEqual(cases[0].volume, 4)
        self.assertEqual(cases[0].duration, 2)
        self.assertEqual(cases[0].level, 3)
        self.assertEqual(cases[3].task(), 'ops_act_now')

    def test_human_blind_latest(self):
        values = [parse_label(r, b'salt') for r in self.execute(label_sql(START))]
        # private-6 reopened by status, private-9 by take, private-a by assign.
        self.assertEqual(sorted(r[1:] for r in values), [(START + 13, 1, 2), (START + 17, 2, 0)])

    def test_versions_do_not_hit_result_limit(self):
        # Source._select runs with result_overflow_mode=throw. Only the outer result counts.
        limits = ('--result_overflow_mode', 'throw', '--max_result_rows', '10')
        rows = self.execute(VERSIONS + case_sql(START, START + 9), *limits)
        self.assertEqual(len(rows), 5)
        self.assertEqual(len(self.execute(VERSIONS + label_sql(START), *limits)), 2)
