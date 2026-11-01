# Changelog

All notable changes to Qorvex are documented here.

## [0.3.0] - 2026-11-01

### Added
- Rust execution engine rewritten as a real process supervisor:
  - Linux: `setrlimit` for CPU, address space, file size, open files and
    processes, plus a dedicated process group that is killed on timeout.
  - Windows: Job Objects for process memory, CPU time and active process
    count; the job is terminated when the wall-clock timeout expires.
  - Wall-clock timeout, stdin forwarding, capped stdout/stderr capture
    (1 MiB per stream) with an `output_trimmed` flag.
  - `sandbox_violations` reports limits that were requested but cannot be
    enforced (network isolation, read-only root, Windows disk quota).
- `qorvex-sandbox` CLI that wraps the engine and prints JSON.
- C API (`run_sandbox`, `free_result`, `free_string`) matching the cgo
  bindings in `pkg/sandbox`.
- 8 Rust unit tests that run on both Windows and Linux.
- CI rewritten as independent `rust`, `go`, `python`, `typescript`, `docker`
  and `release` jobs.

### Fixed
- `.github/workflows/ci.yml` was invalid YAML (duplicate `if`/`run` keys), so
  GitHub Actions never started a single job.
- Rust sandbox referenced non-existent APIs (`std::os::unix::io::pipe`,
  `std::sys::fd::RawFd`) and did not compile on any platform.
- Windows build of the Rust engine no longer depends on undeclared `winapi`
  symbols; it uses the `windows` crate instead.
- Dockerfile referenced a missing `config/` directory, a non-existent
  `qorvex-sandbox` binary, and the wrong health endpoint.
- `pkg/sandbox` cgo declarations now define the result struct layout, so
  field access compiles on Linux.
- Version string in the CLI banner updated from 0.2.0 to 0.3.0.

### Known limitations
- Network and read-only-root isolation are not implemented; the engine reports
  them in `sandbox_violations` instead of silently ignoring the config.
- Windows disk-write limits are not enforced through Job Objects.
- `pkg/platform` tests cannot run on Windows in this environment (the test
  binary is blocked by the OS); they run in Linux CI.

## [0.2.0] - 2026-10-31

### Added
- Report export (SARIF/JSON/HTML), JWT roles and export endpoint.
- Telemetry tests and `forge` severity tests.
- Multi-stage Docker build.

### Fixed
- `sbom.MarshalXML` vet error (renamed to `ToXML`).
- Windows build stub for `pkg/sandbox`.
- Rust sandbox comment syntax.

## [0.1.0] - 2026-10-20

- Initial public commit: API, audit log, policy engine, orchestrator, SBOM,
  report export, TypeScript dashboard, Python scanners.
