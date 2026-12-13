"""Действительные copy и template на localhost, без Docker и доступа к стеку."""

import copy
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import yaml


ROLE = Path(__file__).resolve().parents[1]
TASKS = yaml.safe_load((ROLE / "tasks/main.yml").read_text(encoding="utf-8"))


class ExternalMapsTest(unittest.TestCase):
    def test_engine_config_after_changed_maps_and_interrupted_deploy(self):
        install = copy.deepcopy(next(t for t in TASKS if t["name"].startswith("Карты идентичностей и CMDB")))
        render = copy.deepcopy(next(t for t in TASKS if t["name"].startswith("docker-compose.override.yml")))
        # На тестовом хосте файлы принадлежат текущему пользователю.
        for args in (install["ansible.builtin.copy"], render["ansible.builtin.template"]):
            args.pop("owner", None)
            args.pop("group", None)
        template = render["ansible.builtin.template"]
        template["src"] = str(ROLE / "templates" / template["src"])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dest = root / "etc"
            dest.mkdir()
            for version in ("a", "b", "c"):
                (root / version).write_text("map: " + version, encoding="utf-8")
            plays = []
            # Одна карта поменялась, выкатка оборвалась перед compose up.
            # На следующем запуске copy уже unchanged, но описание контейнера
            # всё равно должно отличаться от ранее запущенного.
            scenarios = [("a", "a"), ("b", "a"), ("b", "a"), ("b", "c"), ("b", "c"), ("", "c")]
            for index, (identity, cmdb) in enumerate(scenarios):
                work = root / str(index)
                work.mkdir()
                variables = {
                    "argus_dir": str(work), "argus_etc_dir": str(dest),
                    "argus_identities_src": str(root / identity) if identity else "",
                    "argus_cmdb_src": str(root / cmdb),
                    "ansible_python_interpreter": sys.executable,
                }
                plays.append(dict(hosts="localhost", connection="local", gather_facts=False,
                                  vars=variables, tasks=[install, render]))
            playbook = root / "play.yml"
            playbook.write_text(yaml.safe_dump(plays, allow_unicode=True), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-m", "ansible.cli.playbook", "-i", "localhost,", str(playbook)],
                cwd=td, text=True, capture_output=True, timeout=90,
                env={"PATH": os.environ["PATH"], "HOME": td, "ANSIBLE_LOCAL_TEMP": td + "/local",
                     "ANSIBLE_REMOTE_TEMP": td + "/remote", "LANG": "en_US.UTF-8"},
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            engines = []
            for index in range(len(scenarios)):
                path = root / str(index) / "docker-compose.override.yml"
                engines.append(yaml.safe_load(path.read_text(encoding="utf-8"))["services"]["engine"])
            self.assertNotEqual(engines[0], engines[1], "изменилась только карта identities")
            self.assertEqual(engines[1], engines[2], "повтор после сбоя должен сохранить новую конфигурацию")
            self.assertNotEqual(engines[2], engines[3], "изменилась только карта CMDB")
            self.assertEqual(engines[3], engines[4], "повтор без изменений не требует пересоздания")
            self.assertEqual(len(engines[5]["volumes"]), 1)
            self.assertEqual((dest / "identities.yml").read_text(encoding="utf-8"), "map: b")
            self.assertEqual((dest / "cmdb.yml").read_text(encoding="utf-8"), "map: c")
