"""Catch repeated probes, stale results, and concurrent duplicate refreshes."""

import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

from hexstrike_lib.server import tool_detection


class ToolDetectionTests(unittest.TestCase):
    def setUp(self):
        tool_detection.clear_tool_detection_cache()
        self.addCleanup(tool_detection.clear_tool_detection_cache)

    @patch.object(tool_detection.shutil, "which")
    def test_unique_names_and_missing_results_are_cached(self, which):
        which.side_effect = lambda name: "/bin/tool" if name == "present" else None
        first = tool_detection.detect_tools(["present", "missing", "missing"])
        self.assertEqual(first, {"present": True, "missing": False})
        self.assertEqual(list(first), ["present", "missing"])
        first["present"] = False
        self.assertEqual(tool_detection.detect_tools(["present", "missing"]),
                         {"present": True, "missing": False})
        self.assertEqual(which.call_count, 2)

    @patch.object(tool_detection.shutil, "which")
    def test_default_ttl_is_one_hour_and_expiration_refreshes_status(self, which):
        clock = [100.0]
        which.return_value = None
        with patch.object(tool_detection.time, "monotonic", side_effect=lambda: clock[0]):
            self.assertEqual(tool_detection.detect_tools(["missing"]), {"missing": False})
            clock[0] = 3699.9
            self.assertEqual(tool_detection.detect_tools(["missing"]), {"missing": False})
            self.assertEqual(which.call_count, 1)
            clock[0] = 3700.0
            which.return_value = "/bin/now-installed"
            self.assertEqual(tool_detection.detect_tools(["missing"]), {"missing": True})
        self.assertEqual(which.call_count, 2)

    @patch.object(tool_detection.shutil, "which", return_value=None)
    def test_custom_ttl_and_explicit_clear_refresh(self, which):
        clock = [100.0]
        with patch.object(tool_detection.time, "monotonic", side_effect=lambda: clock[0]):
            tool_detection.detect_tools(["missing"], ttl=10)
            clock[0] = 109.0
            tool_detection.detect_tools(["missing"], ttl=10)
            self.assertEqual(which.call_count, 1)
            clock[0] = 111.0
            tool_detection.detect_tools(["missing"], ttl=10)
            self.assertEqual(which.call_count, 2)
            tool_detection.clear_tool_detection_cache()
            tool_detection.detect_tools(["missing"], ttl=10)
            self.assertEqual(which.call_count, 3)

    @patch.object(tool_detection.shutil, "which", return_value="/bin/tool")
    def test_changed_snapshot_does_not_return_unrequested_names(self, which):
        tool_detection.detect_tools(["one"])
        self.assertEqual(tool_detection.detect_tools(["two", "one"]),
                         {"two": True, "one": True})
        self.assertEqual(tool_detection.detect_tools([]), {})

    def test_concurrent_cold_and_expired_requests_refresh_once(self):
        for expired in (False, True):
            with self.subTest(expired=expired):
                tool_detection.clear_tool_detection_cache()
                clock = [100.0]
                barrier = threading.Barrier(8)

                def probe(name):
                    time.sleep(0.005)
                    return "/bin/tool" if name == "present" else None

                def request(_):
                    barrier.wait(timeout=5)
                    return tool_detection.detect_tools(["present", "missing", "missing"])

                with patch.object(tool_detection.time, "monotonic", side_effect=lambda: clock[0]), \
                        patch.object(tool_detection.shutil, "which", side_effect=probe) as which:
                    if expired:
                        tool_detection.detect_tools(["present", "missing"])
                        clock[0] += 3600
                        which.reset_mock()
                    with ThreadPoolExecutor(max_workers=8) as pool:
                        results = list(pool.map(request, range(8)))
                    self.assertEqual(results, [{"present": True, "missing": False}] * 8)
                    self.assertEqual(which.call_count, 2)
