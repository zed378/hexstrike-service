# Health Check and Log Growth Fix — Design

## Intent
Stop repeated health checks from creating subprocesses and large log bursts, and cap log growth for the server and webhook containers.

## Goals
- Preserve the `/health` response fields and existing tool/category reporting.
- Detect tools without shell subprocesses and cache both present and missing tools for one hour.
- Bound application and Docker container logs; avoid a separate unbounded autostart log.
- Keep webhook `/health` able to report the server as healthy.

## Non-goals
- Change which security tools are listed or whether they are installed in each image.
- Change scan behavior, authentication, webhook ports, or health-check intervals.
- Deploy or start containers on the shared staging VM.

## Constraints
- Keep the existing response schema and all 124 unique tool names.
- The webhook starts the server as a child process; its standard output/error must remain observable through the container log stream.
- Verification must not read `.env` or start staging containers.

## Approaches
1. **Direct health detection and bounded logging (selected):** use `shutil.which` with a one-hour in-memory TTL cache, including missing results; configure rotating server log files; inherit autostart child output; configure Docker log rotation. This addresses the repeated work and the unbounded log paths while keeping the API unchanged.
2. **Cache failed command execution:** less code, but still invokes the command executor and emits verbose output on cache misses, so the first health check remains expensive.
3. **Refactor tool registry and logging:** reusable abstractions across the application, but expands scope beyond this incident and adds migration risk without a need identified in the note.

## Design
`health_check()` will build its existing categorized tool list and use a module-level, lock-protected cache with a 3600-second TTL. Detection uses `shutil.which`; the cached mapping includes false values. The response continues to report category totals and availability based on the same lists.

The server's file logging will use `RotatingFileHandler` with bounded size and backups. The webhook autostart subprocess will inherit stdout and stderr, removing the separate truncate-mode `hexstrike-autostart.log`; Docker's bounded logging driver will retain child output. Compose services in both standard and VPS definitions will use the same Docker log limits.

Tests will cover cold and warm health checks, cached missing tools, response compatibility, and health status. Compose configuration and log rotation behavior will be checked without starting containers.

## Calls left to the builder
Use a 3600-second tool-detection TTL, 10 MiB per rotated application log with five backups, and Docker `max-size: 10m` with `max-file: "3"`. Do not change tool list membership.
