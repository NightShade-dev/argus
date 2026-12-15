"""Small synthetic fixtures. Running these tests never downloads anything."""
import hashlib
from io import BytesIO
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import recorded_replay as replay


def event():
    return dict(UtcTime="2021-01-02 03:04:05.001", SourceProcessGUID="source-private",
                TargetProcessGUID="target-private", SourceThreadId="987", GrantedAccess="private",
                SourceImage=r"C:\Users\private\AppData\Local\Temp\private.exe",
                TargetImage=r"C:\windows\system32\LSASS.EXE", CallTrace="private", User="private")


def archive(data, name=replay.MEMBER):
    file = BytesIO()
    with tarfile.open(fileobj=file, mode="w:gz") as t:
        member = tarfile.TarInfo(name)
        member.size = len(data)
        t.addfile(member, BytesIO(data))
    file.seek(0)
    return file


class ReplayTest(unittest.TestCase):
    def test_hash_and_limits(self):
        src = b"example"
        with self.assertRaises(ValueError):
            replay.checked_copy(BytesIO(src), BytesIO(), "0" * 64)
        digest = hashlib.sha256(src).hexdigest()
        with patch.object(replay, "MAX_BYTES", 1), self.assertRaises(ValueError):
            replay.checked_copy(BytesIO(src), BytesIO(), digest)
        file = BytesIO()
        replay.checked_copy(BytesIO(src), file, digest)
        self.assertEqual(file.read(), src)

    def test_reduction_and_identity(self):
        r = replay.Reducer()
        e = event()
        row = r.reduce("atomic", ("private", "12", e))
        self.assertNotIn("private", json.dumps(row))
        self.assertEqual(row["attrs"], {"name": "lsass.exe"})
        self.assertEqual(row["object"], "temp")
        self.assertIsNone(r.reduce("atomic", ("PRIVATE", "12", e)))
        self.assertIsNotNone(r.reduce("atomic", ("PRIVATE", "13", e)))
        self.assertNotEqual(row["node"], r.reduce("caldera", ("private", "12", e))["node"])
        e.update(TargetImage=r"C:\other\notlsass.exe", SourceImage=r"C:\Attempt\private.exe")
        unrelated = r.reduce("atomic", ("private", "14", e))
        self.assertEqual(unrelated["object"], "other")
        self.assertEqual(unrelated["attrs"], {"name": "other"})
        with self.assertRaises(ValueError):
            r.reduce("atomic", ("private", "15", dict(e, UtcTime="private")))

    def test_only_sysmon_ten(self):
        base = dict(event_id=10, channel=replay.CHANNEL, record_id=2,
                    computer_name="private", event_data=event())
        data = b"\n".join(json.dumps({"winlog": r}).encode()
                          for r in [dict(base, channel="Security"), dict(base, event_id=1), base])
        expected = [None, None, ("private", "2", event())]
        self.assertEqual(list(replay.json_records(archive(data))), expected)
        with self.assertRaises(ValueError):
            list(replay.json_records(archive(data, "../anything")))
        xml = '<Event xmlns="urn:unit"><System><EventID>{}</EventID><Channel>{}</Channel>' \
              '<Computer>private</Computer><EventRecordID>2</EventRecordID></System>' \
              '<EventData>{}</EventData></Event>'
        fields = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in event().items())
        sample = "".join(xml.format(i, c, fields) for i, c in
                         [(10, "Other"), (1, replay.CHANNEL), (10, replay.CHANNEL)])
        self.assertEqual(list(replay.xml_records(BytesIO(sample.encode()))), expected)

    def test_replay_does_not_infer_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            def run(args, *, check, stdout, env):
                self.assertTrue(check)
                self.assertIn("--decisions", args)
                self.assertIn("ARGUS_SHIPPED_DIR", env)
                for n in (1, 3):
                    stdout.write(json.dumps(dict(origin="replay", rule="unit", events=n)).encode() + b"\n")
            with patch.object(replay.subprocess, "run", run):
                self.assertEqual(replay.replay(directory, "engine"), {"unit": {"incidents": 2, "events": 4}})


if __name__ == "__main__":
    unittest.main()
