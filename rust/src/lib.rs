//! Qorvex Execution Engine
//!
//! Executes untrusted commands with OS-level resource limits and a wall-clock
//! timeout. The implementation is intentionally small and explicit about what
//! it enforces:
//!
//! * Linux  - `setrlimit` (CPU, address space, file size, open files, processes)
//!   and a separate process group so the whole tree can be killed.
//! * Windows - Job Objects (process memory, CPU time, active process count).
//! * Other  - returns an error instead of pretending to isolate the process.
//!
//! Network and filesystem isolation are **not** enforced here. Those require
//! namespace/container setup with elevated privileges and are tracked as a
//! known limitation in the README.

use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Maximum number of bytes captured per stream before the output is truncated.
pub const MAX_OUTPUT_BYTES: usize = 1024 * 1024;

/// Configuration for a sandboxed execution environment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SandboxConfig {
    /// CPU time limit in milliseconds.
    pub cpu_limit_ms: u64,
    /// Virtual memory limit in bytes (Linux) / commit limit (Windows).
    pub memory_limit_bytes: u64,
    /// Maximum file size a child may write, in bytes.
    pub disk_limit_bytes: u64,
    /// Maximum number of processes/threads owned by the child.
    pub process_limit: u32,
    /// Wall-clock timeout in seconds.
    pub timeout_secs: u64,
    /// Requested network isolation (not enforced; see module docs).
    pub network_blocked: bool,
    /// Requested read-only root filesystem (not enforced; see module docs).
    pub readonly_root: bool,
    /// Working directory for the child process.
    pub work_dir: String,
    /// Environment variables allowed to pass through to the child.
    pub env_whitelist: Vec<String>,
    /// Extra rlimits as (name, soft, hard); Linux only.
    pub rlimits: Vec<(String, u64, u64)>,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            cpu_limit_ms: 30_000,
            memory_limit_bytes: 512 * 1024 * 1024,
            disk_limit_bytes: 100 * 1024 * 1024,
            process_limit: 16,
            timeout_secs: 60,
            network_blocked: true,
            readonly_root: true,
            work_dir: String::new(),
            env_whitelist: vec!["PATH".to_string(), "HOME".to_string(), "TMPDIR".to_string()],
            rlimits: vec![
                ("NOFILE".to_string(), 256, 256),
                ("FSIZE".to_string(), 10 * 1024 * 1024, 10 * 1024 * 1024),
            ],
        }
    }
}

/// Result of a sandboxed execution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ExecutionResult {
    /// Process exit code, or -1 when the process was terminated by a signal.
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    /// Wall-clock CPU limit that was requested (not measured CPU time).
    pub cpu_time_ms: u64,
    /// Peak memory usage when the platform reports it, otherwise 0.
    pub memory_peak_bytes: u64,
    pub elapsed_time_ms: u64,
    pub timed_out: bool,
    /// Always false for now: OOM kills surface as a non-zero exit code.
    pub oom_killed: bool,
    /// Limits that were requested but could not be enforced on this platform.
    pub sandbox_violations: Vec<String>,
    /// True when stdout or stderr exceeded [`MAX_OUTPUT_BYTES`].
    pub output_trimmed: bool,
}

/// Executes `cmd` inside the platform sandbox.
pub fn execute(
    cmd: &str,
    args: &[String],
    input: &[u8],
    config: &SandboxConfig,
) -> Result<ExecutionResult, String> {
    if cmd.trim().is_empty() {
        return Err("command must not be empty".to_string());
    }

    #[cfg(target_os = "linux")]
    {
        linux::run(cmd, args, input, config)
    }

    #[cfg(target_os = "windows")]
    {
        windows_sandbox::run(cmd, args, input, config)
    }

    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        let _ = (cmd, args, input, config);
        Err("sandbox is not supported on this operating system".to_string())
    }
}

// ---------------------------------------------------------------------------
// Shared process supervision
// ---------------------------------------------------------------------------

struct RawOutput {
    exit_code: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    timed_out: bool,
    elapsed_ms: u64,
    trimmed: bool,
}

/// Builds a command with a scrubbed environment and piped stdio.
fn base_command(cmd: &str, args: &[String], config: &SandboxConfig) -> Command {
    let mut command = Command::new(cmd);
    command.args(args);
    command.env_clear();
    for key in &config.env_whitelist {
        if let Ok(value) = std::env::var(key) {
            command.env(key, value);
        }
    }
    if !config.work_dir.is_empty() {
        command.current_dir(&config.work_dir);
    }
    command.stdin(Stdio::piped());
    command.stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    command
}

/// Waits for the child, enforcing the wall-clock timeout, and captures output.
///
/// `kill` is called when the deadline is reached; it must terminate the child
/// (and, where supported, its descendants).
fn supervise<F>(mut child: Child, input: Vec<u8>, timeout: Duration, kill: F) -> RawOutput
where
    F: FnOnce(&mut Child),
{
    let start = Instant::now();

    let mut stdin = child.stdin.take();
    let writer = thread::spawn(move || {
        if let Some(mut pipe) = stdin.take() {
            let _ = pipe.write_all(&input);
        }
    });

    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_reader = stdout.map(|s| thread::spawn(move || read_capped(s)));
    let err_reader = stderr.map(|s| thread::spawn(move || read_capped(s)));

    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(_) => break None,
        }
        if start.elapsed() >= timeout {
            timed_out = true;
            kill(&mut child);
            break child.wait().ok();
        }
        thread::sleep(Duration::from_millis(10));
    };

    let _ = writer.join();
    let (stdout, out_trimmed) = join_reader(out_reader);
    let (stderr, err_trimmed) = join_reader(err_reader);

    let exit_code = status.and_then(|s| s.code()).unwrap_or(-1);

    RawOutput {
        exit_code,
        stdout,
        stderr,
        timed_out,
        elapsed_ms: start.elapsed().as_millis() as u64,
        trimmed: out_trimmed || err_trimmed,
    }
}

type ReaderHandle = thread::JoinHandle<(Vec<u8>, bool)>;

fn join_reader(handle: Option<ReaderHandle>) -> (Vec<u8>, bool) {
    match handle {
        Some(h) => h.join().unwrap_or_else(|_| (Vec::new(), false)),
        None => (Vec::new(), false),
    }
}

/// Reads at most [`MAX_OUTPUT_BYTES`], then drains the rest so the child never
/// blocks on a full pipe. Returns the captured bytes and whether data was lost.
fn read_capped<R: Read>(mut reader: R) -> (Vec<u8>, bool) {
    let mut captured = Vec::new();
    let mut buffer = [0u8; 16 * 1024];
    let mut trimmed = false;

    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = MAX_OUTPUT_BYTES.saturating_sub(captured.len());
                if remaining == 0 {
                    trimmed = true;
                    continue;
                }
                let take = remaining.min(n);
                captured.extend_from_slice(&buffer[..take]);
                if take < n {
                    trimmed = true;
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    (captured, trimmed)
}

fn finish(raw: RawOutput, config: &SandboxConfig, violations: Vec<String>) -> ExecutionResult {
    let cpu_time_ms = if raw.elapsed_ms > config.cpu_limit_ms {
        raw.elapsed_ms
    } else {
        config.cpu_limit_ms
    };

    ExecutionResult {
        exit_code: raw.exit_code,
        stdout: String::from_utf8_lossy(&raw.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&raw.stderr).into_owned(),
        cpu_time_ms,
        memory_peak_bytes: 0,
        elapsed_time_ms: raw.elapsed_ms,
        timed_out: raw.timed_out,
        oom_killed: false,
        sandbox_violations: violations,
        output_trimmed: raw.trimmed,
    }
}

/// Limits that are requested by the config but cannot be enforced on any OS.
fn unenforced_limits(config: &SandboxConfig) -> Vec<String> {
    let mut violations = Vec::new();
    if config.network_blocked {
        violations.push("network isolation is not enforced by this build".to_string());
    }
    if config.readonly_root {
        violations.push("read-only root filesystem is not enforced by this build".to_string());
    }
    violations
}

// ---------------------------------------------------------------------------
// Linux implementation
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::os::unix::process::CommandExt;

    pub fn run(
        cmd: &str,
        args: &[String],
        input: &[u8],
        config: &SandboxConfig,
    ) -> Result<ExecutionResult, String> {
        let mut command = base_command(cmd, args, config);

        let cpu_seconds = (config.cpu_limit_ms / 1000).max(1);
        let memory = config.memory_limit_bytes;
        let disk = config.disk_limit_bytes;
        let extra = config.rlimits.clone();

        // SAFETY: the closure only calls async-signal-safe libc functions.
        unsafe {
            command.pre_exec(move || {
                // New process group so the whole tree can be signalled.
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                set_limit(libc::RLIMIT_CPU as libc::c_int, cpu_seconds, cpu_seconds)?;
                set_limit(libc::RLIMIT_AS as libc::c_int, memory, memory)?;
                set_limit(libc::RLIMIT_FSIZE as libc::c_int, disk, disk)?;
                for (name, soft, hard) in &extra {
                    if let Some(resource) = resource_by_name(name) {
                        set_limit(resource, *soft, *hard)?;
                    }
                }
                Ok(())
            });
        }

        let child = command
            .spawn()
            .map_err(|e| format!("failed to spawn '{}': {}", cmd, e))?;

        let raw = supervise(
            child,
            input.to_vec(),
            Duration::from_secs(config.timeout_secs.max(1)),
            |child| {
                // Kill the process group, then the child itself as a fallback.
                let pid = child.id() as i32;
                unsafe {
                    libc::kill(-pid, libc::SIGKILL);
                }
                let _ = child.kill();
            },
        );

        Ok(finish(raw, config, unenforced_limits(config)))
    }

    fn set_limit(resource: libc::c_int, soft: u64, hard: u64) -> std::io::Result<()> {
        let limit = libc::rlimit {
            rlim_cur: soft as libc::rlim_t,
            rlim_max: hard as libc::rlim_t,
        };
        // SAFETY: `limit` is a valid rlimit struct.
        if unsafe { libc::setrlimit(resource as _, &limit) } == -1 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn resource_by_name(name: &str) -> Option<libc::c_int> {
        match name.to_ascii_uppercase().as_str() {
            "CPU" => Some(libc::RLIMIT_CPU as libc::c_int),
            "AS" => Some(libc::RLIMIT_AS as libc::c_int),
            "FSIZE" => Some(libc::RLIMIT_FSIZE as libc::c_int),
            "NOFILE" => Some(libc::RLIMIT_NOFILE as libc::c_int),
            "NPROC" => Some(libc::RLIMIT_NPROC as libc::c_int),
            "CORE" => Some(libc::RLIMIT_CORE as libc::c_int),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Windows implementation
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod windows_sandbox {
    use super::*;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
        JOB_OBJECT_LIMIT_PROCESS_TIME,
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    pub fn run(
        cmd: &str,
        args: &[String],
        input: &[u8],
        config: &SandboxConfig,
    ) -> Result<ExecutionResult, String> {
        let mut command = base_command(cmd, args, config);
        command.creation_flags(CREATE_NO_WINDOW);

        let mut child = command
            .spawn()
            .map_err(|e| format!("failed to spawn '{}': {}", cmd, e))?;

        let job = create_job(config)?;
        let process = HANDLE(child.as_raw_handle() as _);

        // SAFETY: `job` is a valid job handle and `process` is a live process handle.
        if let Err(e) = unsafe { AssignProcessToJobObject(job, process) } {
            let _ = unsafe { CloseHandle(job) };
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("failed to assign process to job object: {}", e));
        }

        let raw = supervise(
            child,
            input.to_vec(),
            Duration::from_secs(config.timeout_secs.max(1)),
            |child| {
                // Terminating the job kills every process it contains.
                unsafe {
                    let _ = TerminateJobObject(job, 1);
                }
                let _ = child.kill();
            },
        );

        // SAFETY: the job handle is owned by this function and no longer used.
        unsafe {
            let _ = CloseHandle(job);
        }

        let mut violations = unenforced_limits(config);
        if config.disk_limit_bytes > 0 {
            violations.push("disk write limit is not enforced on Windows".to_string());
        }

        Ok(finish(raw, config, violations))
    }

    fn create_job(config: &SandboxConfig) -> Result<HANDLE, String> {
        // SAFETY: null security attributes and name are valid for CreateJobObjectW.
        let job = unsafe { CreateJobObjectW(None, None) }
            .map_err(|e| format!("failed to create job object: {}", e))?;

        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let mut flags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_PROCESS_MEMORY;

        info.BasicLimitInformation.ActiveProcessLimit = config.process_limit.max(1);
        info.ProcessMemoryLimit = config.memory_limit_bytes as usize;

        if config.cpu_limit_ms > 0 {
            // 100-nanosecond intervals.
            info.BasicLimitInformation.PerProcessUserTimeLimit =
                (config.cpu_limit_ms * 10_000) as i64;
            flags |= JOB_OBJECT_LIMIT_PROCESS_TIME;
        }
        info.BasicLimitInformation.LimitFlags = flags;

        // SAFETY: `info` outlives the call and its size is passed correctly.
        let result = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const std::ffi::c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };

        if let Err(e) = result {
            unsafe {
                let _ = CloseHandle(job);
            }
            return Err(format!("failed to configure job object: {}", e));
        }

        Ok(job)
    }
}

// ---------------------------------------------------------------------------
// C API used by pkg/sandbox (Go, cgo)
// ---------------------------------------------------------------------------

#[repr(C)]
pub struct CSandboxResult {
    pub exit_code: i32,
    pub stdout: *mut std::ffi::c_char,
    pub stderr: *mut std::ffi::c_char,
    pub cpu_time_ms: u64,
    pub memory_peak_bytes: u64,
    pub elapsed_time_ms: u64,
    pub timed_out: u8,
    pub oom_killed: u8,
    pub sandbox_violations: *mut std::ffi::c_char,
    pub output_trimmed: u8,
}

fn to_c_string(value: &str) -> *mut std::ffi::c_char {
    let sanitized = value.replace('\0', "");
    std::ffi::CString::new(sanitized)
        .map(|s| s.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

/// # Safety
/// `cmd` must be a valid NUL-terminated string. `args` is a newline-separated
/// argument list. `input` is a NUL-terminated stdin buffer. `cfg` may be null.
#[no_mangle]
pub unsafe extern "C" fn run_sandbox(
    cmd: *const std::ffi::c_char,
    args: *const std::ffi::c_char,
    input: *const std::ffi::c_char,
    cfg: *const SandboxConfig,
) -> *mut CSandboxResult {
    if cmd.is_null() {
        return std::ptr::null_mut();
    }

    let cmd = std::ffi::CStr::from_ptr(cmd).to_string_lossy().into_owned();
    let raw_args = if args.is_null() {
        String::new()
    } else {
        std::ffi::CStr::from_ptr(args)
            .to_string_lossy()
            .into_owned()
    };
    let args: Vec<String> = raw_args
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| line.to_string())
        .collect();
    let stdin = if input.is_null() {
        Vec::new()
    } else {
        std::ffi::CStr::from_ptr(input).to_bytes().to_vec()
    };
    let config = if cfg.is_null() {
        SandboxConfig::default()
    } else {
        (*cfg).clone()
    };

    match execute(&cmd, &args, &stdin, &config) {
        Ok(result) => Box::into_raw(Box::new(CSandboxResult {
            exit_code: result.exit_code,
            stdout: to_c_string(&result.stdout),
            stderr: to_c_string(&result.stderr),
            cpu_time_ms: result.cpu_time_ms,
            memory_peak_bytes: result.memory_peak_bytes,
            elapsed_time_ms: result.elapsed_time_ms,
            timed_out: result.timed_out as u8,
            oom_killed: result.oom_killed as u8,
            sandbox_violations: to_c_string(&result.sandbox_violations.join("\n")),
            output_trimmed: result.output_trimmed as u8,
        })),
        Err(_) => std::ptr::null_mut(),
    }
}

/// # Safety
/// `result` must come from [`run_sandbox`] and must not be freed twice.
#[no_mangle]
pub unsafe extern "C" fn free_result(result: *mut CSandboxResult) {
    if result.is_null() {
        return;
    }
    let boxed = Box::from_raw(result);
    if !boxed.stdout.is_null() {
        drop(std::ffi::CString::from_raw(boxed.stdout));
    }
    if !boxed.stderr.is_null() {
        drop(std::ffi::CString::from_raw(boxed.stderr));
    }
    if !boxed.sandbox_violations.is_null() {
        drop(std::ffi::CString::from_raw(boxed.sandbox_violations));
    }
}

/// # Safety
/// `value` must be a pointer returned by this library's string helpers.
#[no_mangle]
pub unsafe extern "C" fn free_string(value: *mut std::ffi::c_char) {
    if !value.is_null() {
        drop(std::ffi::CString::from_raw(value));
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn shell(script: &str) -> (String, Vec<String>) {
        #[cfg(target_os = "windows")]
        {
            (
                "cmd.exe".to_string(),
                vec!["/C".to_string(), script.to_string()],
            )
        }
        #[cfg(not(target_os = "windows"))]
        {
            (
                "/bin/sh".to_string(),
                vec!["-c".to_string(), script.to_string()],
            )
        }
    }

    fn config() -> SandboxConfig {
        SandboxConfig {
            timeout_secs: 5,
            ..SandboxConfig::default()
        }
    }

    #[test]
    fn captures_stdout() {
        let (cmd, args) = shell("echo hello");
        let result = execute(&cmd, &args, b"", &config()).expect("execution failed");
        assert!(
            result.stdout.contains("hello"),
            "stdout: {:?}",
            result.stdout
        );
        assert_eq!(result.exit_code, 0);
        assert!(!result.timed_out);
    }

    #[test]
    fn captures_stderr() {
        let (cmd, args) = shell("echo oops 1>&2");
        let result = execute(&cmd, &args, b"", &config()).expect("execution failed");
        assert!(
            result.stderr.contains("oops"),
            "stderr: {:?}",
            result.stderr
        );
    }

    #[test]
    fn reports_non_zero_exit_code() {
        let (cmd, args) = shell("exit 3");
        let result = execute(&cmd, &args, b"", &config()).expect("execution failed");
        assert_eq!(result.exit_code, 3);
    }

    #[test]
    fn forwards_stdin() {
        #[cfg(target_os = "windows")]
        let script = "more";
        #[cfg(not(target_os = "windows"))]
        let script = "cat";

        let (cmd, args) = shell(script);
        let result = execute(&cmd, &args, b"piped input\n", &config()).expect("execution failed");
        assert!(
            result.stdout.contains("piped input"),
            "stdout: {:?}",
            result.stdout
        );
    }

    #[test]
    fn enforces_timeout() {
        #[cfg(target_os = "windows")]
        let script = "ping -n 6 127.0.0.1 > nul";
        #[cfg(not(target_os = "windows"))]
        let script = "sleep 5";

        let (cmd, args) = shell(script);
        let mut cfg = config();
        cfg.timeout_secs = 1;

        let start = Instant::now();
        let result = execute(&cmd, &args, b"", &cfg).expect("execution failed");

        assert!(result.timed_out, "process should have timed out");
        assert!(
            start.elapsed() < Duration::from_secs(4),
            "kill was too slow"
        );
    }

    #[test]
    fn scrubs_environment() {
        std::env::set_var("QORVEX_SECRET", "leaked");

        #[cfg(target_os = "windows")]
        let script = "echo %QORVEX_SECRET%";
        #[cfg(not(target_os = "windows"))]
        let script = "echo $QORVEX_SECRET";

        let (cmd, args) = shell(script);
        let result = execute(&cmd, &args, b"", &config()).expect("execution failed");

        assert!(
            !result.stdout.contains("leaked"),
            "secret leaked into child: {:?}",
            result.stdout
        );
    }

    #[test]
    fn rejects_unknown_command() {
        let result = execute("qorvex-command-that-does-not-exist", &[], b"", &config());
        assert!(result.is_err());
    }

    #[test]
    fn reports_unenforced_limits() {
        let (cmd, args) = shell("echo ok");
        let result = execute(&cmd, &args, b"", &config()).expect("execution failed");
        assert!(result
            .sandbox_violations
            .iter()
            .any(|v| v.contains("network isolation")));
    }
}
