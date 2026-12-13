"""Два последовательных запуска задач роли для каждой внешней карты, только localhost."""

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
    def test_only_changed_maps_trigger_engine_recreate(self):
        install = copy.deepcopy(next(t for t in TASKS if t["name"].startswith("Карты идентичностей и CMDB")))
        restart = next(t for t in TASKS if t["name"].startswith("Пересоздать движок после смены"))
        self.assertIn("--force-recreate", restart["ansible.builtin.shell"]["cmd"])
        # Копируем от текущего пользователя, команду Docker заменяем меткой.
        for key in ("owner", "group"):
            install["ansible.builtin.copy"].pop(key, None)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dest = root / "etc"
            dest.mkdir()
            for name in ("identities", "cmdb"):
                (root / name).write_text("new", encoding="utf-8")
                (dest / (name + ".yml")).write_text("old", encoding="utf-8")
            plays = []
            for name in ("identities", "cmdb", None):
                for attempt in range(2 if name else 1):
                    variables = {
                        "argus_etc_dir": str(dest),
                        "argus_sync": {"stdout_lines": []},
                        "argus_git": {"changed": False},
                        "ansible_python_interpreter": sys.executable,
                    }
                    for source in ("identities", "cmdb"):
                        variables[f"argus_{source}_src"] = str(root / source) if name == source else ""
                    expected = name is not None and attempt == 0
                    plays.append(dict(
                        hosts="localhost", connection="local", gather_facts=False, vars=variables,
                        tasks=[install, {
                            "ansible.builtin.debug": {"msg": "recreate engine"},
                            "when": restart["when"], "register": "recreation",
                        }, {
                            "ansible.builtin.assert": {
                                "that": ["recreation is not skipped" if expected else "recreation is skipped"],
                                "fail_msg": f"{name}, попытка {attempt + 1}, ожидаем пересоздание {expected}",
                            },
                        }],
                    ))
            playbook = root / "play.yml"
            playbook.write_text(yaml.safe_dump(plays, allow_unicode=True), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-m", "ansible.cli.playbook", "-i", "localhost,", str(playbook)],
                cwd=td, text=True, capture_output=True, timeout=90,
                env={"PATH": os.environ["PATH"], "HOME": td, "ANSIBLE_LOCAL_TEMP": td + "/local",
                     "ANSIBLE_REMOTE_TEMP": td + "/remote", "LANG": "en_US.UTF-8"},
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            for name in ("identities", "cmdb"):
                self.assertEqual((dest / (name + ".yml")).read_text(encoding="utf-8"), "new")
