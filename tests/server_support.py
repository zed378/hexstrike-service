"""Import real routes without creating unused scan workspaces on Windows."""

import importlib
from pathlib import Path
from unittest.mock import patch


def load_server():
    mkdir = Path.mkdir

    def mkdir_scan_workspace(path, *args, **kwargs):
        if path.as_posix() in {"/tmp/hexstrike_envs", "/tmp/hexstrike_files"}:
            return None
        return mkdir(path, *args, **kwargs)

    with patch.object(Path, "mkdir", autospec=True, side_effect=mkdir_scan_workspace):
        return importlib.import_module("hexstrike_server")
