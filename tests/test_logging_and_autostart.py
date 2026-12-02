"""Bound on-disk log retention and retain child output/readiness behavior."""

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, mock_open, patch

from hexstrike_lib import server_control
from tests.server_support import load_server

server = load_server()


class LoggingTests(unittest.TestCase):
    def setUp(self):
        self.root = logging.getLogger()
        self.old_handlers = self.root.handlers[:]
        self.old_level = self.root.level
        self.root.handlers = []
        self.addCleanup(self.restore_logging)

    def restore_logging(self):
        for handler in self.root.handlers:
            handler.close()
        self.root.handlers = self.old_handlers
        self.root.setLevel(self.old_level)

    def test_configured_file_rotates_and_retains_only_five_backups(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "hexstrike.log"
            server.configure_logging(str(path))
            files = [h for h in self.root.handlers if isinstance(h, logging.FileHandler)]
            self.assertEqual(len(files), 1)
            handler = files[0]
            self.assertIsInstance(handler, RotatingFileHandler)
            self.assertEqual(handler.maxBytes, 10 * 1024 * 1024)
            self.assertEqual(handler.backupCount, 5)
            streams = [h for h in self.root.handlers if not isinstance(h, logging.FileHandler)]
            self.assertEqual(len(streams), 1)
            self.assertIs(streams[0].stream, sys.stdout)
            self.assertEqual(self.root.level, logging.INFO)
            self.assertEqual(handler.formatter._fmt,
                             "%(asctime)s - %(name)s - %(levelname)s - %(message)s")
            for _ in range(65):
                handler.handle(logging.LogRecord("rotation", logging.INFO, __file__, 1,
                                                 "x" * (1024 * 1024), (), None))
            handler.flush()
            self.assertEqual({p.name for p in Path(directory).iterdir()},
                             {"hexstrike.log"} | {"hexstrike.log.%s" % i for i in range(1, 6)})
            self.assertTrue(all(p.stat().st_size <= 10 * 1024 * 1024
                                for p in Path(directory).iterdir()))
            handler.close()

    def test_permission_error_keeps_stdout_logging(self):
        with patch.object(server, "RotatingFileHandler", side_effect=PermissionError("read-only")):
            server.configure_logging("forbidden/hexstrike.log")
        self.assertEqual(len(self.root.handlers), 1)
        self.assertIs(self.root.handlers[0].stream, sys.stdout)
        self.assertFalse(isinstance(self.root.handlers[0], logging.FileHandler))
        self.assertEqual(self.root.level, logging.INFO)


class AutostartTests(unittest.TestCase):
    def test_child_inherits_output_and_retries_readiness(self):
        with patch.object(server_control, "AUTOSTART_SERVER", True), \
                patch.object(server_control.os.path, "exists", return_value=True), \
                patch.object(server_control.subprocess, "Popen") as popen, \
                patch.object(server_control.requests, "get",
                             side_effect=[ConnectionError(), Mock(ok=False), Mock(ok=True)]) as get, \
                patch.object(server_control.time, "sleep") as sleep, \
                patch("builtins.open", mock_open()) as opened:
            server_control.maybe_autostart_server()
        opened.assert_not_called()
        popen.assert_called_once_with(
            [sys.executable, server_control.SERVER_SCRIPT, "--port", "8888"],
            stdout=None, stderr=subprocess.STDOUT, cwd=server_control.ROOT,
        )
        self.assertEqual(get.call_count, 3)
        get.assert_called_with(server_control.HEXSTRIKE_SERVER + "/health", timeout=5)
        self.assertEqual(sleep.call_count, 2)
        sleep.assert_called_with(3)

    def test_disabled_or_missing_script_does_not_start_child(self):
        for enabled, exists in ((False, True), (True, False)):
            with self.subTest(enabled=enabled, exists=exists), \
                    patch.object(server_control, "AUTOSTART_SERVER", enabled), \
                    patch.object(server_control.os.path, "exists", return_value=exists), \
                    patch.object(server_control.subprocess, "Popen") as popen, \
                    patch.object(server_control.requests, "get") as get:
                server_control.maybe_autostart_server()
                popen.assert_not_called()
                get.assert_not_called()

    def test_unhealthy_child_stops_waiting_after_forty_attempts(self):
        with patch.object(server_control, "AUTOSTART_SERVER", True), \
                patch.object(server_control.os.path, "exists", return_value=True), \
                patch.object(server_control.subprocess, "Popen"), \
                patch.object(server_control.requests, "get", return_value=Mock(ok=False)) as get, \
                patch.object(server_control.time, "sleep") as sleep, \
                patch("builtins.open", mock_open()):
            server_control.maybe_autostart_server()
        self.assertEqual(get.call_count, 40)
        self.assertEqual(sleep.call_count, 40)
