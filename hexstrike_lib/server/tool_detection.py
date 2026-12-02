"""Process-local, subprocess-free tool availability snapshots."""

import shutil
import threading
import time
from typing import Dict, Iterable, Optional, Tuple

_lock = threading.Lock()
_cache_key: Optional[Tuple[str, ...]] = None
_cache_time = 0.0
_cache: Dict[str, bool] = {}


def detect_tools(names: Iterable[str], ttl: float = 3600.0) -> Dict[str, bool]:
    """Return an ordered copy of availability, caching missing tools as well."""
    global _cache_key, _cache_time, _cache
    key = tuple(dict.fromkeys(names))
    with _lock:
        if key != _cache_key or time.monotonic() - _cache_time >= ttl:
            snapshot = {name: shutil.which(name) is not None for name in key}
            _cache = snapshot
            _cache_key = key
            _cache_time = time.monotonic()
        return _cache.copy()


def clear_tool_detection_cache() -> None:
    """Invalidate the process-local snapshot on an explicit refresh request."""
    global _cache_key, _cache_time, _cache
    with _lock:
        _cache_key = None
        _cache_time = 0.0
        _cache = {}
