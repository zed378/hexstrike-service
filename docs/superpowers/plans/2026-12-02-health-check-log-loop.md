# Health Check Log Loop Fix Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make health checks reuse non-subprocess tool detection and bound every server/container log path so repeated checks cannot recreate the reported disk-filling loop.

**Architecture:** Add a small, lock-protected tool-availability cache that uses `shutil.which` and caches both true and false results for one hour. The core health route consumes that cache while keeping its current response shape and tool categories. Configure rotating application logging, inherit autostart child output into the parent container stream, and apply Docker JSON log limits to all long-running Compose services.

**Tech Stack:** Python 3.8+, Flask, `shutil.which`, `threading`, `logging.handlers.RotatingFileHandler`, Docker Compose YAML, `unittest`/`unittest.mock`.

**Spec:** `docs/superpowers/specs/2026-12-02-health-check-log-loop-design.md`

## Global Constraints

- Keep the `/health` response fields and category names unchanged.
- Keep the existing tool-list membership and preserve the 124 unique keys in `tools_status`.
- Use a 3600-second in-memory detection TTL and cache missing tools as `False`.
- Application log files use 10 MiB rotation with five backups.
- Docker services use `json-file` logging with `max-size: "10m"` and `max-file: "3"`.
- Do not read `.env`, start staging containers, or change scan/auth behavior.
- Update `FIX-health-check-log-loop.md` only after the implementation has passed the stated checks.

## Review Focus

- Concurrent or repeated health requests must not call `shutil.which` again before the TTL expires; test cold, warm, and expired cache paths in Task 1.
- Missing tools must remain represented as `False` and must be cached; test this in Task 1.
- Duplicate entries in the source category lists must not create extra probes while response counts remain compatible; test unique-key and category totals in Task 2.
- Autostart must not recreate an unbounded `hexstrike-autostart.log`; test the `Popen` arguments in Task 3.
- Every Compose service that can run the server/webhook must carry bounded logging options; test both Compose files in Task 4.

### Task 1: Add cached, subprocess-free tool detection

**Files:**
- Create: `hexstrike_lib/server/tool_detection.py`
- Create: `tests/__init__.py`
- Test: `tests/test_tool_detection.py`

**Interfaces:**
- Produces `detect_tools(names: Iterable[str], ttl: float = 3600.0) -> Dict[str, bool]`.
- Produces `clear_tool_detection_cache() -> None` for deterministic tests and process-local refreshes.
- `detect_tools` preserves first-seen name order, removes duplicate names before probing, and returns a new mapping containing cached true/false values.

- [ ] **Step 1: Write the failing tests**

Add tests that patch `hexstrike_lib.server.tool_detection.shutil.which` and assert:

```python
def test_detect_tools_probes_unique_names_and_caches_missing_results():
    which.side_effect = lambda name: "/bin/tool" if name == "present" else None
    assert detect_tools(["present", "missing", "missing"]) == {
        "present": True,
        "missing": False,
    }
    assert detect_tools(["present", "missing"]) == {
        "present": True,
        "missing": False,
    }
    assert which.call_count == 2


def test_detect_tools_refreshes_after_ttl():
    clock = [100.0]
    which.return_value = None
    with patch.object(tool_detection.time, "monotonic", side_effect=lambda: clock[0]):
        assert detect_tools(["missing"], ttl=10) == {"missing": False}
        clock[0] = 111.0
        assert detect_tools(["missing"], ttl=10) == {"missing": False}
    assert which.call_count == 2
```

Also assert `clear_tool_detection_cache()` causes the next call to probe again.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest tests.test_tool_detection -v`
Expected: FAIL because `hexstrike_lib.server.tool_detection` and its public functions do not exist.

- [ ] **Step 3: Implement the cache**

Create `tool_detection.py` with a module-level cache key, timestamp, mapping, and `threading.Lock`. Use `time.monotonic()` for TTL comparisons and `shutil.which(name) is not None` for each unique name. Hold the lock while checking/updating the single process-local snapshot so concurrent health requests cannot duplicate a refresh. Return a copy of the cached mapping so callers cannot mutate shared state.

- [ ] **Step 4: Run the focused tests**

Run: `python -m unittest tests.test_tool_detection -v`
Expected: PASS with no subprocess or shell command involved.

- [ ] **Step 5: Commit**

```bash
git add tests/test_tool_detection.py hexstrike_lib/server/tool_detection.py
git commit -m "fix: cache subprocess-free tool detection"
```

### Task 2: Use the detector in the core health route

**Files:**
- Modify: `hexstrike_lib/server/routes/core.py:9-119`
- Test: `tests/test_core_health.py`

**Interfaces:**
- Consumes `detect_tools` from `hexstrike_lib.server.tool_detection`.
- Keeps `health_check()` as the Flask `GET /health` handler and preserves `tools_status`, `all_essential_tools_available`, `total_tools_available`, `total_tools_count`, `category_stats`, `cache_stats`, `telemetry`, and `uptime` response fields.

- [ ] **Step 1: Write the failing tests**

Create a Flask request-context test around `health_check()` that patches the route module's `detect_tools` return value and runtime telemetry/cache objects. Assert the JSON response contains all existing fields, has one status entry per unique tool, retains the category totals, and does not call `execute_command`. Add a second test that patches `shutil.which` at the detector boundary, calls the route twice, and asserts the second call performs zero additional probes.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest tests.test_core_health -v`
Expected: FAIL because `core.health_check()` still calls `execute_command("which ...")` for every listed entry.

- [ ] **Step 3: Replace command probing with the detector**

Import `detect_tools` into the route module and replace the per-tool `execute_command` loop with one call over the existing `all_tools` list. Leave the categorized lists and response construction intact. Build category availability from the returned mapping; do not alter the existing duplicate list entries or public response field names.

- [ ] **Step 4: Run focused and regression tests**

Run: `python -m unittest tests.test_tool_detection tests.test_core_health -v`
Expected: PASS; the route makes no subprocess calls for health detection and `tools_status` still exposes the 124 unique names.

- [ ] **Step 5: Commit**

```bash
git add tests/test_core_health.py hexstrike_lib/server/routes/core.py
git commit -m "fix: use cached detection in health endpoint"
```

### Task 3: Bound application logging and remove the separate autostart file

**Files:**
- Modify: `hexstrike_server.py:13-24`
- Modify: `hexstrike_lib/server_control.py:16-32`
- Test: `tests/test_logging_and_autostart.py`

**Interfaces:**
- `hexstrike_server.py` continues configuring the root logging format and stdout stream, while its file handler is a `RotatingFileHandler` with `maxBytes=10 * 1024 * 1024` and `backupCount=5`.
- Produces `configure_logging(log_path: str = "hexstrike.log") -> None`, called once during server bootstrap and safe to call from an isolated test.
- `maybe_autostart_server()` continues starting the same server command and readiness loop, but child stdout/stderr flow to the parent process/container stream and no `hexstrike-autostart.log` is opened.

- [ ] **Step 1: Write the failing tests**

Add a logging test that calls `configure_logging(temp_log_path)` in an isolated temporary directory and asserts the file handler is a `RotatingFileHandler` with the specified limits. Add an autostart test that patches `subprocess.Popen`, `requests.get`, and configuration flags, then asserts the call does not pass a file object opened in truncate mode or reference `hexstrike-autostart.log`, while retaining the server script, port, cwd, and readiness behavior.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest tests.test_logging_and_autostart -v`
Expected: FAIL because the server uses `logging.FileHandler` and autostart opens `hexstrike-autostart.log` with mode `"w"`.

- [ ] **Step 3: Implement bounded logging and inherited output**

Implement `configure_logging(log_path: str = "hexstrike.log") -> None` with `logging.handlers.RotatingFileHandler` and the exact limits from the global constraints, retaining the stream handler and permission fallback; call it from module bootstrap. Change `Popen` so stdout is inherited and stderr is merged into that inherited stream (`stdout=None`, `stderr=subprocess.STDOUT`); remove the file-open path and unused dependency on a separate autostart log.

- [ ] **Step 4: Run focused tests**

Run: `python -m unittest tests.test_logging_and_autostart -v`
Expected: PASS, including the permission fallback and autostart argument assertions.

- [ ] **Step 5: Commit**

```bash
git add tests/test_logging_and_autostart.py hexstrike_server.py hexstrike_lib/server_control.py
git commit -m "fix: rotate server logs and inherit autostart output"
```

### Task 4: Add Docker log limits and update the incident note

**Files:**
- Modify: `deploy/docker-compose.yml` (all long-running services)
- Modify: `deploy/docker-compose.vps.yml` (both VPS services)
- Modify: `FIX-health-check-log-loop.md`
- Test: `tests/test_compose_logging.py`

**Interfaces:**
- Every service in both Compose files that can run HexStrike or its webhook declares `logging.driver: json-file`, `logging.options.max-size: "10m"`, and `logging.options.max-file: "3"`.
- The incident note changes status from **belum diperbaiki** to a dated fixed/verified status and records the implemented controls and measured verification results without exposing `.env` contents.

- [ ] **Step 1: Write the failing tests**

Add a YAML/text validation test that loads both Compose files (using the project’s available YAML parser; otherwise validate the exact service blocks as text) and asserts every service has the three logging settings. Add assertions that no production Compose file enables an unbounded autostart log path.

- [ ] **Step 2: Run tests to verify they fail**

Run: `python -m unittest tests.test_compose_logging -v`
Expected: FAIL because neither Compose file currently declares logging limits.

- [ ] **Step 3: Update Compose logging configuration**

Add the same bounded `json-file` logging stanza under each service in `deploy/docker-compose.yml` and `deploy/docker-compose.vps.yml`. Do not change health-check commands, intervals, ports, volumes, image tags, or environment values.

- [ ] **Step 4: Update the incident note after implementation evidence exists**

Replace the unresolved status with the verification date, summarize the detector/cache, rotating file handler, inherited autostart output, and Compose limits, and fill the completion criteria with actual command/test results. Keep the staging safety warning and do not start the shared VM containers.

- [ ] **Step 5: Run focused tests and Compose config validation**

Run: `python -m unittest tests.test_compose_logging -v`
Run: `docker compose -f deploy/docker-compose.yml config`
Run: `docker compose -f deploy/docker-compose.vps.yml config`
Expected: PASS/config renders successfully; no containers are started.

- [ ] **Step 6: Commit**

```bash
git add deploy/docker-compose.yml deploy/docker-compose.vps.yml FIX-health-check-log-loop.md tests/test_compose_logging.py
git commit -m "fix: bound compose logs for health check services"
```

### Task 5: Full verification and completion review

**Files:**
- Modify if needed: files from Tasks 1-4 only

- [ ] **Step 1: Run the complete test suite**

Run: `python -m unittest discover -s tests -v`
Expected: all repository tests pass. If the repository has no prior suite, the new tests are the complete local suite.

- [ ] **Step 2: Run static checks for the changed Python files**

Run: `python -m compileall -q hexstrike_lib hexstrike_server.py`
Expected: exit code 0 with no syntax errors.

- [ ] **Step 3: Verify the health route without staging containers**

Use a local Flask test client or isolated process to call the server `/health` twice with `shutil.which` patched/observed. Confirm the second call adds zero probes, `tools_status` contains 124 unique keys, and the webhook health contract remains `hexstrike_server_healthy: true` when the upstream response is healthy.

- [ ] **Step 4: Review the diff and incident note**

Run: `git diff --check` and `git status --short`
Expected: no whitespace errors, only intended files changed, and the note’s completion criteria match recorded evidence.

- [ ] **Step 5: Report completion with evidence**

Include the changed files, test/config commands and outcomes, and the fact that staging containers were not started.
