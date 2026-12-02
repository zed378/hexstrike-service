"""Health detection must preserve the public contract without command execution."""

import unittest
from unittest.mock import patch

from hexstrike_lib.server import tool_detection
from tests.server_support import load_server

server = load_server()
from hexstrike_lib.server.routes import core


CATEGORY_TOTALS = {
    "essential": 8, "network": 10, "web_security": 19, "vuln_scanning": 4,
    "password": 5, "binary": 13, "forensics": 16, "cloud": 10, "osint": 13,
    "exploitation": 3, "api": 8, "wireless": 4, "additional": 14,
}
HEALTH_FIELDS = {
    "status", "message", "version", "tools_status", "all_essential_tools_available",
    "total_tools_available", "total_tools_count", "category_stats", "cache_stats",
    "telemetry", "uptime",
}


class CoreHealthTests(unittest.TestCase):
    def setUp(self):
        tool_detection.clear_tool_detection_cache()
        self.addCleanup(tool_detection.clear_tool_detection_cache)

    def test_health_uses_detector_preserving_duplicate_category_counts(self):
        def detected(names):
            self.assertEqual(len(names), 127)
            self.assertEqual(len(set(names)), 124)
            return {name: name in {"nmap", "paramspider", "graphql-scanner", "jwt-analyzer"}
                    for name in names}

        with patch.object(core, "detect_tools", side_effect=detected) as detector, \
                patch.object(core, "execute_command", return_value={"success": False}) as execute, \
                patch.object(core.cache, "get_stats", return_value={"hits": 7}), \
                patch.object(core.telemetry, "get_stats", return_value={"requests": 2}), \
                patch.object(core.telemetry, "stats", {"start_time": 100}), \
                patch.object(core.time, "time", return_value=125):
            with server.app.test_request_context("/health"):
                data = core.health_check().get_json()
        detector.assert_called_once()
        execute.assert_not_called()
        self.assertEqual(set(data), HEALTH_FIELDS)
        self.assertEqual(data["status"], "healthy")
        self.assertEqual(data["version"], "6.0.0")
        self.assertEqual(len(data["tools_status"]), 124)
        self.assertEqual(data["total_tools_count"], 127)
        self.assertEqual(data["total_tools_available"], 4)
        self.assertFalse(data["all_essential_tools_available"])
        self.assertEqual(data["cache_stats"], {"hits": 7})
        self.assertEqual(data["telemetry"], {"requests": 2})
        self.assertEqual(data["uptime"], 25)
        available = {"essential": 1, "web_security": 1, "vuln_scanning": 2, "additional": 3}
        self.assertEqual(data["category_stats"], {
            name: {"total": total, "available": available.get(name, 0)}
            for name, total in CATEGORY_TOTALS.items()
        })

    def test_real_client_cold_warm_expired_missing_and_all_present(self):
        clock = [100.0]
        with patch.object(tool_detection.shutil, "which", return_value=None) as which, \
                patch.object(tool_detection.time, "monotonic", side_effect=lambda: clock[0]), \
                patch.object(core, "execute_command", return_value={"success": False}) as execute, \
                patch("subprocess.Popen", side_effect=AssertionError("health spawned subprocess")):
            client = server.app.test_client()
            first = client.get("/health")
            self.assertEqual(first.status_code, 200)
            data = first.get_json()
            self.assertEqual(set(data), HEALTH_FIELDS)
            self.assertEqual(len(data["tools_status"]), 124)
            self.assertEqual(data["total_tools_available"], 0)
            self.assertFalse(any(data["tools_status"].values()))
            self.assertEqual(which.call_count, 124)
            second = client.get("/health")
            self.assertEqual(second.status_code, 200)
            self.assertEqual(second.get_json()["tools_status"], data["tools_status"])
            self.assertEqual(which.call_count, 124)
            clock[0] += 3600
            which.return_value = "/bin/tool"
            third = client.get("/health").get_json()
            self.assertEqual(which.call_count, 248)
            self.assertEqual(third["total_tools_available"], 124)
            self.assertTrue(third["all_essential_tools_available"])
            self.assertEqual(third["category_stats"], {
                name: {"total": total, "available": total}
                for name, total in CATEGORY_TOTALS.items()
            })
            execute.assert_not_called()

    def test_webhook_reports_healthy_upstream_without_starting_server(self):
        import requests
        from hexstrike_lib import webhook_app

        upstream = server.app.test_client()

        def get_health(url, timeout):
            self.assertEqual(url, webhook_app.config.HEXSTRIKE_SERVER + "/health")
            self.assertEqual(timeout, 5)
            reply = upstream.get("/health")
            response = requests.Response()
            response.status_code = reply.status_code
            response._content = reply.data
            return response

        with patch.object(tool_detection.shutil, "which", return_value=None) as which, \
                patch.object(webhook_app.requests, "get", side_effect=get_health), \
                patch.object(core, "execute_command", return_value={"success": False}), \
                patch.object(webhook_app, "maybe_autostart_server") as autostart:
            client = webhook_app.create_app().test_client()
            for _ in range(2):
                response = client.get("/health")
                self.assertEqual(response.status_code, 200)
                self.assertTrue(response.get_json()["hexstrike_server_healthy"])
            self.assertEqual(which.call_count, 124)
            autostart.assert_not_called()
