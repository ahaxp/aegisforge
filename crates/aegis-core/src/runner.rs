//! Shell-free process execution.
//!
//! The runner never builds a command string and never invokes a shell: a
//! binary is started with `Command::new(program).args(&args)`, where `args`
//! is an owned `Vec<String>` rendered from a manifest. Arguments are
//! validated for NUL bytes and total length before spawning, stdout and
//! stderr are drained on dedicated threads (so a chatty tool cannot deadlock
//! the parent), each stream is capped so a runaway tool cannot exhaust memory,
//! and a timeout kills the child instead of hanging the UI.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use nix::sys::signal::{killpg, Signal};
#[cfg(unix)]
use nix::unistd::Pid;
use serde::{Deserialize, Serialize};

use crate::error::RunnerError;
use crate::interrupt::{self, Interrupt};
use crate::model::RunStatus;

/// Hard limit for the rendered argument vector (Windows caps at 32767).
const MAX_ARGS_BYTES: usize = 30_000;
/// Bytes kept from stdout and stderr; the rest is read and discarded so the
/// child never blocks on a full pipe.
const MAX_CAPTURE_BYTES: usize = 64 * 1024 * 1024;
/// How long to wait for stdout/stderr to reach EOF after the child exits.
///
/// A tool can leave a descendant holding an inherited pipe open. The direct
/// child is gone, so the run is over; waiting forever would turn it into a
/// hang. The child's own output was drained concurrently while it ran, so a
/// short grace is enough to collect what is left in the pipe buffer.
const DRAIN_GRACE: Duration = Duration::from_secs(2);
/// Grace period between the polite termination request and a hard kill.
#[cfg(unix)]
const TERM_GRACE: Duration = Duration::from_secs(1);
#[cfg(windows)]
const TERM_GRACE: Duration = Duration::from_millis(750);

/// Optional execution sandbox requested by the workspace configuration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sandbox {
    /// Run the tool directly; the scope guard and runner still apply.
    #[default]
    Off,
    /// Wrap the tool in `bubblewrap` with a read-only root, a private PID/IPC
    /// namespace and shared networking. Linux only.
    Bubblewrap,
}

impl Sandbox {
    /// Stable name used in `aegis.toml` and diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Sandbox::Off => "off",
            Sandbox::Bubblewrap => "bubblewrap",
        }
    }
}

/// A fully rendered command, ready for validation and execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandPlan {
    /// Program or binary name, for example `nmap`.
    pub program: String,
    /// Argument vector, for example `["-sT", "-oX", "out.xml", "10.0.0.5"]`.
    pub args: Vec<String>,
}

impl CommandPlan {
    /// Creates a plan.
    pub fn new(program: impl Into<String>, args: Vec<String>) -> Self {
        CommandPlan {
            program: program.into(),
            args,
        }
    }

    /// Validates the program and every argument before anything is spawned.
    pub fn validate(&self) -> Result<(), RunnerError> {
        if self.program.trim().is_empty() {
            return Err(RunnerError::EmptyProgram);
        }
        if self.program.contains('\0') {
            return Err(RunnerError::NulInProgram);
        }
        let mut total = self.program.len();
        for (index, arg) in self.args.iter().enumerate() {
            if arg.contains('\0') {
                return Err(RunnerError::NulInArgument { index });
            }
            total += arg.len() + 1;
        }
        if total > MAX_ARGS_BYTES {
            return Err(RunnerError::ArgsTooLong {
                bytes: total,
                limit: MAX_ARGS_BYTES,
            });
        }
        Ok(())
    }

    /// Renders a copy-paste friendly command line for logs and dry runs.
    ///
    /// This string is for humans only; it is never passed to a shell.
    pub fn display(&self) -> String {
        let mut rendered = quote(&self.program);
        for arg in &self.args {
            rendered.push(' ');
            rendered.push_str(&quote(arg));
        }
        rendered
    }
}

fn quote(value: &str) -> String {
    let needs_quotes = value.is_empty()
        || value
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\'' | '\\' | '$' | '`'));
    if !needs_quotes {
        return value.to_string();
    }
    let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

/// Everything captured from one completed (or killed) execution.
#[derive(Debug, Clone)]
pub struct RunOutcome {
    pub status: RunStatus,
    pub exit_code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub duration: Duration,
    pub timed_out: bool,
}

impl RunOutcome {
    /// stdout decoded lossily; scanner output is not always valid UTF-8.
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// stderr decoded lossily.
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }

    /// Whether the tool exited cleanly.
    pub fn succeeded(&self) -> bool {
        self.status == RunStatus::Succeeded
    }
}

/// Executes a plan with a hard timeout.
///
/// A non-zero exit code is not an error: it is reported through
/// [`RunOutcome::status`] so the caller can keep the captured output.
pub fn run(plan: &CommandPlan, timeout: Duration) -> Result<RunOutcome, RunnerError> {
    run_with(plan, timeout, interrupt::global())
}

/// Executes a plan with a hard timeout and a cooperative interrupt flag.
///
/// A raised flag before the spawn returns [`RunStatus::Interrupted`] without
/// starting anything; a flag raised while the tool runs kills and reaps the
/// child, so Ctrl+C never leaves an orphan behind.
pub fn run_with(
    plan: &CommandPlan,
    timeout: Duration,
    interrupt: &Interrupt,
) -> Result<RunOutcome, RunnerError> {
    run_impl(plan, timeout, interrupt, None)
}

/// Executes a plan and writes `input` to the child's stdin.
///
/// Used by the external parser tier, which receives the raw tool output as a
/// JSON document on stdin. Everything else — the shell-free spawn, the
/// timeout, the process-tree kill and the capture caps — is shared with
/// [`run`], so a stuck normalizer cannot outlive the run that started it.
pub fn run_with_input(
    plan: &CommandPlan,
    timeout: Duration,
    input: &[u8],
) -> Result<RunOutcome, RunnerError> {
    run_impl(plan, timeout, interrupt::global(), Some(input))
}

fn run_impl(
    plan: &CommandPlan,
    timeout: Duration,
    interrupt: &Interrupt,
    input: Option<&[u8]>,
) -> Result<RunOutcome, RunnerError> {
    plan.validate()?;
    let started = Instant::now();
    if interrupt.requested() {
        return Ok(RunOutcome {
            status: RunStatus::Interrupted,
            exit_code: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
            duration: started.elapsed(),
            timed_out: false,
        });
    }
    let mut command = Command::new(&plan.program);
    command
        .args(&plan.args)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // The child leads its own process group, so a timeout can signal every
        // descendant it started instead of only the direct child.
        command.process_group(0);
    }
    let mut child = command.spawn().map_err(|source| RunnerError::Spawn {
        program: plan.program.clone(),
        source,
    })?;

    if let Some(input) = input {
        if let Some(mut stdin) = child.stdin.take() {
            let payload = input.to_vec();
            // A payload can exceed the pipe buffer, so write it from a thread
            // while the parent keeps polling the child. A child that exits
            // before reading everything is not an error: its exit status and
            // captured output already tell the caller what happened.
            thread::spawn(move || {
                use std::io::Write;
                let _ = stdin.write_all(&payload);
            });
        }
    }

    let stdout_capture = Capture::default();
    let stderr_capture = Capture::default();
    let mut readers = Vec::new();
    if let Some(stream) = child.stdout.take() {
        readers.push(drain(stream, stdout_capture.clone()));
    }
    if let Some(stream) = child.stderr.take() {
        readers.push(drain(stream, stderr_capture.clone()));
    }

    let mut timed_out = false;
    let mut interrupted = false;
    let exit_status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {}
            Err(source) => {
                terminate_tree(&mut child);
                return Err(RunnerError::Wait {
                    program: plan.program.clone(),
                    source,
                });
            }
        }
        if interrupt.requested() {
            interrupted = true;
            terminate_tree(&mut child);
            break None;
        }
        if !timeout.is_zero() && started.elapsed() >= timeout {
            timed_out = true;
            terminate_tree(&mut child);
            break None;
        }
        thread::sleep(Duration::from_millis(20));
    };

    // The child is reaped (or its tree was killed); collect what the pipes
    // hold, but never wait forever for a descendant that inherited them.
    drain_with_grace(readers);
    let stdout = stdout_capture.snapshot();
    let stderr = stderr_capture.snapshot();
    let exit_code = exit_status.and_then(|status| status.code());
    let status = if interrupted {
        RunStatus::Interrupted
    } else if timed_out {
        RunStatus::TimedOut
    } else if exit_code == Some(0) {
        RunStatus::Succeeded
    } else {
        RunStatus::Failed
    };

    Ok(RunOutcome {
        status,
        exit_code,
        stdout,
        stderr,
        duration: started.elapsed(),
        timed_out,
    })
}

/// Executes a plan through the optional sandbox configured for the workspace.
///
/// `writable` lists directories the tool may write to inside the sandbox;
/// evidence directories normally cover this. The sandbox never changes the
/// scope decision, the timeout, the limiter or the process-tree kill path.
pub fn run_sandboxed(
    plan: &CommandPlan,
    timeout: Duration,
    sandbox: Sandbox,
    writable: &[PathBuf],
) -> Result<RunOutcome, RunnerError> {
    if sandbox == Sandbox::Off {
        return run(plan, timeout);
    }
    let wrapped = sandbox_plan(plan, sandbox, writable)?;
    run(&wrapped, timeout)
}

/// Executes a plan through the optional sandbox and feeds it `input` on stdin.
///
/// Tier C normalizers get the same confinement as the scanner that produced
/// the data they normalize; without this a hostile normalizer would run
/// outside the sandbox exactly when it processes attacker-controlled output.
pub fn run_with_input_sandboxed(
    plan: &CommandPlan,
    timeout: Duration,
    input: &[u8],
    sandbox: Sandbox,
    writable: &[PathBuf],
) -> Result<RunOutcome, RunnerError> {
    if sandbox == Sandbox::Off {
        return run_with_input(plan, timeout, input);
    }
    let wrapped = sandbox_plan(plan, sandbox, writable)?;
    run_with_input(&wrapped, timeout, input)
}

#[cfg(target_os = "linux")]
fn sandbox_plan(
    plan: &CommandPlan,
    sandbox: Sandbox,
    writable: &[PathBuf],
) -> Result<CommandPlan, RunnerError> {
    debug_assert_eq!(sandbox, Sandbox::Bubblewrap);
    let bwrap = find_in_path("bwrap").ok_or_else(|| {
        RunnerError::Sandbox("bubblewrap (`bwrap`) is not installed or not on PATH".to_string())
    })?;
    let bwrap = std::path::absolute(&bwrap).unwrap_or(bwrap);
    Ok(bubblewrap_plan_with(&bwrap, plan, writable))
}

#[cfg(target_os = "linux")]
fn bubblewrap_plan_with(bwrap: &Path, plan: &CommandPlan, writable: &[PathBuf]) -> CommandPlan {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let mut args: Vec<String> = [
        "--die-with-parent",
        "--new-session",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--share-net",
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
    ]
    .iter()
    .map(|arg| (*arg).to_string())
    .collect();
    let mut seen = std::collections::BTreeSet::new();
    for directory in writable {
        let absolute = std::path::absolute(directory).unwrap_or_else(|_| directory.clone());
        if !absolute.is_dir() || !seen.insert(absolute.clone()) {
            continue;
        }
        let path = absolute.to_string_lossy().into_owned();
        args.push("--bind".to_string());
        args.push(path.clone());
        args.push(path);
    }
    args.push("--chdir".to_string());
    args.push(cwd.to_string_lossy().into_owned());
    args.push("--".to_string());
    args.push(plan.program.clone());
    args.extend(plan.args.iter().cloned());
    CommandPlan::new(bwrap.to_string_lossy().into_owned(), args)
}

#[cfg(not(target_os = "linux"))]
fn sandbox_plan(
    _plan: &CommandPlan,
    _sandbox: Sandbox,
    _writable: &[PathBuf],
) -> Result<CommandPlan, RunnerError> {
    Err(RunnerError::Sandbox(format!(
        "sandbox {} is only available on Linux",
        _sandbox.as_str()
    )))
}

/// Stops the child and every process it started.
///
/// Unix children lead their own process group: SIGTERM is sent to the whole
/// group, then SIGKILL after a short grace period. Windows uses `taskkill /T`
/// (its console equivalent of a polite close), then `/T /F`. Both paths reap
/// the direct child so no zombie survives the call.
fn terminate_tree(child: &mut Child) {
    #[cfg(unix)]
    {
        let group = Pid::from_raw(child.id() as i32);
        let _ = killpg(group, Signal::SIGTERM);
        if !wait_for_exit(child, TERM_GRACE) {
            let _ = killpg(group, Signal::SIGKILL);
        }
        // Keep a direct kill as a fallback in case the group signal failed.
        let _ = child.kill();
        let _ = child.wait();
    }
    #[cfg(windows)]
    {
        let pid = child.id().to_string();
        let _ = taskkill(&pid, false);
        if !wait_for_exit(child, TERM_GRACE) {
            let _ = taskkill(&pid, true);
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[cfg(windows)]
fn taskkill(pid: &str, force: bool) -> std::io::Result<std::process::ExitStatus> {
    let mut command = Command::new("taskkill");
    command.args(["/PID", pid, "/T"]);
    if force {
        command.arg("/F");
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
}

/// Polls the child until it exits or the grace period runs out.
fn wait_for_exit(child: &mut Child, grace: Duration) -> bool {
    let deadline = Instant::now() + grace;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) => {}
            Err(_) => return false,
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Bytes captured so far by a drain thread; safe to snapshot before EOF.
#[derive(Debug, Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    fn push(&self, bytes: &[u8], limit: usize) {
        let Ok(mut kept) = self.0.lock() else {
            return;
        };
        let room = limit.saturating_sub(kept.len());
        if room > 0 {
            kept.extend_from_slice(&bytes[..bytes.len().min(room)]);
        }
    }

    fn snapshot(&self) -> Vec<u8> {
        self.0.lock().map(|kept| kept.clone()).unwrap_or_default()
    }
}

fn drain(stream: impl Read + Send + 'static, capture: Capture) -> thread::JoinHandle<()> {
    thread::spawn(move || drain_into(stream, MAX_CAPTURE_BYTES, &capture))
}

/// Joins the drain threads, but only for [`DRAIN_GRACE`].
///
/// The watcher owns the handles, so a pipe held open by a surviving
/// descendant is detached instead of blocking the caller. The captured bytes
/// remain readable while the threads are still alive.
fn drain_with_grace(readers: Vec<thread::JoinHandle<()>>) {
    if readers.is_empty() {
        return;
    }
    let (done_tx, done_rx) = mpsc::channel();
    thread::spawn(move || {
        for reader in readers {
            let _ = reader.join();
        }
        let _ = done_tx.send(());
    });
    let _ = done_rx.recv_timeout(DRAIN_GRACE);
}

#[cfg(test)]
fn drain_limited(stream: impl Read, limit: usize) -> Vec<u8> {
    let capture = Capture::default();
    drain_into(stream, limit, &capture);
    capture.snapshot()
}

fn drain_into(mut stream: impl Read, limit: usize, capture: &Capture) {
    let mut buffer = [0u8; 8 * 1024];
    loop {
        let read = match stream.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        capture.push(&buffer[..read], limit);
    }
}

/// Short timeout used when probing a tool's version for `aegis doctor`.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Renders only the first line of `--version` output for the doctor report.
///
/// Returns `None` when the probe fails, which is how `doctor` spots binaries
/// that share a name with a catalog tool but are something else entirely.
pub fn version_line(plan: &CommandPlan) -> Option<String> {
    let outcome = run(plan, PROBE_TIMEOUT).ok()?;
    if !outcome.succeeded() {
        return None;
    }
    let text = if outcome.stdout_text().trim().is_empty() {
        outcome.stderr_text()
    } else {
        outcome.stdout_text()
    };
    let line = text.lines().find(|line| !line.trim().is_empty())?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    Some(trimmed.chars().take(120).collect())
}

/// Searches `PATH` for a binary, honouring `PATHEXT` on Windows.
pub fn find_in_path(program: &str) -> Option<PathBuf> {
    if program.trim().is_empty() {
        return None;
    }
    let candidate = Path::new(program);
    if candidate.components().count() > 1 {
        return candidate.is_file().then(|| candidate.to_path_buf());
    }
    let path = std::env::var_os("PATH")?;
    let extensions = executable_extensions();
    for directory in std::env::split_paths(&path) {
        let direct = directory.join(program);
        if direct.is_file() {
            return Some(direct);
        }
        for extension in &extensions {
            let with_extension = directory.join(format!("{program}{extension}"));
            if with_extension.is_file() {
                return Some(with_extension);
            }
        }
    }
    None
}

fn executable_extensions() -> Vec<String> {
    if cfg!(windows) {
        let raw = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
        let mut values: Vec<String> = raw
            .split(';')
            .filter(|item| !item.trim().is_empty())
            .map(|item| item.trim().to_ascii_uppercase())
            .collect();
        values.push(String::new());
        values
    } else {
        vec![String::new()]
    }
}

/// Builds the `--version` plan for the doctor command.
pub fn version_plan(program: &str) -> CommandPlan {
    version_plan_with(program, "--version")
}

/// Builds a version probe using the flag a manifest declares.
pub fn version_plan_with(program: &str, version_arg: &str) -> CommandPlan {
    CommandPlan::new(program.to_string(), vec![version_arg.to_string()])
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::interrupt::Interrupt;

    fn shell(script: &str) -> CommandPlan {
        if cfg!(windows) {
            CommandPlan::new("cmd", vec!["/C".to_string(), script.to_string()])
        } else {
            CommandPlan::new("/bin/sh", vec!["-c".to_string(), script.to_string()])
        }
    }

    #[test]
    fn rejects_nul_bytes_in_arguments() {
        let plan = CommandPlan::new("nmap", vec!["-sT\0".to_string()]);
        assert!(matches!(
            plan.validate(),
            Err(RunnerError::NulInArgument { index: 0 })
        ));
    }

    #[test]
    fn rejects_empty_program() {
        assert!(matches!(
            CommandPlan::new("  ", vec![]).validate(),
            Err(RunnerError::EmptyProgram)
        ));
    }

    #[test]
    fn rejects_oversized_argument_vectors() {
        let plan = CommandPlan::new("tool", vec!["x".repeat(40_000)]);
        assert!(matches!(
            plan.validate(),
            Err(RunnerError::ArgsTooLong { .. })
        ));
    }

    #[test]
    fn captures_stdout_and_exit_code() {
        let outcome = run(&shell("echo aegis"), Duration::from_secs(30)).expect("run");
        assert!(outcome.succeeded(), "exit: {:?}", outcome.exit_code);
        assert!(outcome.stdout_text().contains("aegis"));
    }

    #[cfg(unix)]
    #[test]
    fn a_descendant_holding_the_pipe_does_not_hang_the_run() {
        let started = Instant::now();
        let outcome = run(&shell("sleep 5 & echo done"), Duration::from_secs(30)).expect("run");
        assert!(outcome.succeeded(), "exit: {:?}", outcome.exit_code);
        assert!(outcome.stdout_text().contains("done"));
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "waited for a descendant to close the pipe: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn an_off_sandbox_still_feeds_stdin_to_the_child() {
        let plan = if cfg!(windows) {
            CommandPlan::new("cmd", vec!["/C".to_string(), "more".to_string()])
        } else {
            CommandPlan::new("/bin/sh", vec!["-c".to_string(), "cat".to_string()])
        };
        let outcome = run_with_input_sandboxed(
            &plan,
            Duration::from_secs(30),
            b"aegis normalizer",
            Sandbox::Off,
            &[],
        )
        .expect("run");
        assert!(outcome.succeeded(), "exit: {:?}", outcome.exit_code);
        assert!(outcome.stdout_text().contains("aegis normalizer"));
    }

    #[test]
    fn non_zero_exit_is_reported_not_raised() {
        let outcome = run(&shell("exit 7"), Duration::from_secs(30)).expect("run");
        assert_eq!(outcome.status, RunStatus::Failed);
        assert_eq!(outcome.exit_code, Some(7));
    }

    #[test]
    fn timeout_kills_the_child() {
        let plan = if cfg!(windows) {
            CommandPlan::new(
                "cmd",
                vec!["/C".to_string(), "ping -n 6 127.0.0.1 > NUL".to_string()],
            )
        } else {
            CommandPlan::new("/bin/sh", vec!["-c".to_string(), "sleep 5".to_string()])
        };
        let outcome = run(&plan, Duration::from_millis(250)).expect("run");
        assert_eq!(outcome.status, RunStatus::TimedOut);
        assert!(outcome.timed_out);
    }

    #[cfg(unix)]
    #[test]
    fn timeout_kills_the_whole_process_group() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-process-tree"));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let sentinel = dir.join("descendant-survived.txt");
        let script = format!("(sleep 2; echo late > '{}') & sleep 30", sentinel.display());
        let plan = CommandPlan::new("/bin/sh", vec!["-c".to_string(), script]);
        let outcome = run(&plan, Duration::from_millis(300)).expect("run");
        assert_eq!(outcome.status, RunStatus::TimedOut);
        thread::sleep(Duration::from_millis(2_500));
        assert!(
            !sentinel.exists(),
            "a descendant outlived the killed process group"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn capture_is_capped_without_blocking_the_reader() {
        let input = vec![b'a'; 5_000];
        let kept = drain_limited(std::io::Cursor::new(input), 1_024);
        assert_eq!(kept.len(), 1_024);
        assert!(kept.iter().all(|byte| *byte == b'a'));
    }

    #[test]
    fn display_quotes_arguments_with_spaces() {
        let plan = CommandPlan::new(
            "tool",
            vec![
                "--target".to_string(),
                "2001:db8::5".to_string(),
                "two words".to_string(),
            ],
        );
        assert_eq!(plan.display(), "tool --target 2001:db8::5 \"two words\"");
    }

    #[test]
    fn missing_binary_is_a_path_scan_miss() {
        assert!(find_in_path("aegis-binary-that-does-not-exist-9f3c").is_none());
    }

    #[test]
    fn an_interrupt_before_the_spawn_never_starts_the_tool() {
        let flag = Interrupt::new();
        flag.request();
        let plan = CommandPlan::new("aegis-binary-that-does-not-exist-9f3c", Vec::new());
        let outcome = run_with(&plan, Duration::from_secs(1), &flag).expect("outcome");
        assert_eq!(outcome.status, RunStatus::Interrupted);
        assert_eq!(outcome.exit_code, None);
    }

    #[test]
    fn an_interrupt_kills_a_running_child() {
        let flag = Interrupt::new();
        let waiter = flag.clone();
        let signal = thread::spawn(move || {
            thread::sleep(Duration::from_millis(200));
            waiter.request();
        });
        let plan = if cfg!(windows) {
            CommandPlan::new(
                "cmd",
                vec!["/C".to_string(), "ping -n 31 127.0.0.1 > NUL".to_string()],
            )
        } else {
            CommandPlan::new("/bin/sh", vec!["-c".to_string(), "sleep 30".to_string()])
        };
        let started = Instant::now();
        let outcome = run_with(&plan, Duration::from_secs(25), &flag).expect("run");
        signal.join().ok();
        assert_eq!(outcome.status, RunStatus::Interrupted);
        assert!(!outcome.timed_out);
        assert!(
            started.elapsed() < Duration::from_secs(10),
            "the child must be killed promptly: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn sandbox_off_is_exactly_the_direct_runner() {
        let outcome = run_sandboxed(
            &shell("echo sandbox-off"),
            Duration::from_secs(30),
            Sandbox::Off,
            &[],
        )
        .expect("run");
        assert!(outcome.stdout_text().contains("sandbox-off"));
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn bubblewrap_is_refused_outside_linux() {
        let error = run_sandboxed(
            &shell("echo never"),
            Duration::from_secs(5),
            Sandbox::Bubblewrap,
            &[],
        )
        .expect_err("bubblewrap is Linux-only");
        assert!(matches!(error, RunnerError::Sandbox(_)), "{error}");
        assert!(error.to_string().contains("only available on Linux"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bubblewrap_wraps_the_original_plan() {
        let dir = std::env::temp_dir().join(crate::model::new_id("aegis-sandbox"));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let plan = CommandPlan::new("nmap", vec!["-sT".to_string(), "192.0.2.10".to_string()]);
        let wrapped = bubblewrap_plan_with(Path::new("/usr/bin/bwrap"), &plan, &[dir.clone()]);
        assert_eq!(wrapped.program, "/usr/bin/bwrap");
        let separator = wrapped
            .args
            .iter()
            .position(|arg| arg == "--")
            .expect("command separator");
        assert_eq!(
            wrapped.args[separator + 1..]
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["nmap", "-sT", "192.0.2.10"]
        );
        assert!(wrapped.args[..separator]
            .iter()
            .any(|arg| arg == "--unshare-pid"));
        assert!(wrapped.args[..separator]
            .iter()
            .any(|arg| arg == "--share-net"));
        let bind = wrapped
            .args
            .iter()
            .position(|arg| arg == "--bind")
            .expect("writable bind");
        assert_eq!(wrapped.args[bind + 1], wrapped.args[bind + 2]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
