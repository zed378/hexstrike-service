"""Validate parsed service logging policy without loading environment files."""

import json
from pathlib import Path
import unittest

import yaml


ROOT = Path(__file__).resolve().parents[1]
COMPOSE_FILES = ("deploy/docker-compose.yml", "deploy/docker-compose.vps.yml")


class ComposeLoggingTests(unittest.TestCase):
    def test_every_service_has_bounded_json_logs(self):
        for filename in COMPOSE_FILES:
            config = yaml.safe_load((ROOT / filename).read_text(encoding="utf-8"))
            self.assertTrue(config["services"])
            for name, service in config["services"].items():
                with self.subTest(file=filename, service=name):
                    self.assertEqual(service.get("logging"), {
                        "driver": "json-file",
                        "options": {"max-size": "10m", "max-file": "3"},
                    })

    def test_no_service_redirects_to_unbounded_autostart_file(self):
        for filename in COMPOSE_FILES:
            config = yaml.safe_load((ROOT / filename).read_text(encoding="utf-8"))
            for name, service in config["services"].items():
                with self.subTest(file=filename, service=name):
                    self.assertNotIn("hexstrike-autostart.log", json.dumps(service))
