//! Concurrency and start-rate limits for tool executions.
//!
//! The engine cannot see individual HTTP requests inside a scanner, so two
//! controls are provided:
//!
//! * a process-start budget ([`Limiter`]) that bounds how many tools run at
//!   once and how quickly they start, and
//! * an optional `rate_args` template in a manifest, which passes the
//!   configured request rate to a tool that supports its own throttling.
//!
//! Limits are global (`aegis.toml`) with optional per-tool overrides in the
//! manifest. A permit is released when the tool process has been reaped, so a
//! crashed caller cannot leak a slot.

use std::collections::BTreeMap;
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::registry::RateLimit;

/// One second is the only window a start-rate limit needs.
const WINDOW: Duration = Duration::from_secs(1);
/// How long a blocked caller sleeps before re-checking a full window.
const RATE_POLL: Duration = Duration::from_millis(100);
/// How long a blocked caller waits for a concurrency slot.
const SLOT_POLL: Duration = Duration::from_millis(20);

#[derive(Debug)]
struct State {
    active: usize,
    active_by_tool: BTreeMap<String, usize>,
    window_start: Instant,
    started: u32,
    started_by_tool: BTreeMap<String, u32>,
}

/// Bounds concurrent tool processes and process starts per second.
#[derive(Debug)]
pub struct Limiter {
    max_concurrency: usize,
    requests_per_second: u32,
    state: Mutex<State>,
    changed: Condvar,
}

impl Limiter {
    /// Creates a limiter; a zero concurrency is treated as one.
    pub fn new(max_concurrency: usize, requests_per_second: u32) -> Self {
        Limiter {
            max_concurrency: max_concurrency.max(1),
            requests_per_second,
            state: Mutex::new(State {
                active: 0,
                active_by_tool: BTreeMap::new(),
                window_start: Instant::now(),
                started: 0,
                started_by_tool: BTreeMap::new(),
            }),
            changed: Condvar::new(),
        }
    }

    /// Global concurrency limit.
    pub fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }

    /// Global process starts per second; zero means unlimited.
    pub fn requests_per_second(&self) -> u32 {
        self.requests_per_second
    }

    /// Waits until a slot and a start budget are available.
    ///
    /// The returned permit must stay alive for as long as the process runs.
    pub fn acquire(&self, tool: &str, limit: Option<&RateLimit>) -> Permit<'_> {
        let tool_concurrency = limit
            .and_then(|limit| limit.max_concurrency)
            .unwrap_or(self.max_concurrency)
            .max(1);
        // A per-tool rate may be stricter than the global one, never looser:
        // the global budget still counts every tool's starts.
        let tool_rate = limit
            .and_then(|limit| limit.requests_per_second)
            .unwrap_or(self.requests_per_second);

        let mut state = self.lock();
        loop {
            let now = Instant::now();
            if now.duration_since(state.window_start) >= WINDOW {
                state.window_start = now;
                state.started = 0;
                state.started_by_tool.clear();
            }
            let tool_active = state.active_by_tool.get(tool).copied().unwrap_or(0);
            let global_slot = state.active < self.max_concurrency;
            let tool_slot = tool_active < tool_concurrency;
            let tool_started = state.started_by_tool.get(tool).copied().unwrap_or(0);
            let rate_ok = rate_allows(
                self.requests_per_second,
                state.started,
                tool_rate,
                tool_started,
            );
            if global_slot && tool_slot && rate_ok {
                state.active += 1;
                *state.active_by_tool.entry(tool.to_string()).or_insert(0) += 1;
                state.started += 1;
                *state.started_by_tool.entry(tool.to_string()).or_insert(0) += 1;
                return Permit {
                    limiter: self,
                    tool: tool.to_string(),
                };
            }
            let wait = if !rate_ok { RATE_POLL } else { SLOT_POLL };
            state = self.wait(state, wait);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn wait<'a>(
        &'a self,
        state: std::sync::MutexGuard<'a, State>,
        wait: Duration,
    ) -> std::sync::MutexGuard<'a, State> {
        self.changed
            .wait_timeout(state, wait)
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .0
    }
}

/// Whether another start fits both rate budgets. Zero means unlimited.
fn rate_allows(global_rate: u32, global_started: u32, tool_rate: u32, tool_started: u32) -> bool {
    (global_rate == 0 || global_started < global_rate)
        && (tool_rate == 0 || tool_started < tool_rate)
}

/// A held concurrency slot; dropping it wakes every waiter.
#[derive(Debug)]
pub struct Permit<'a> {
    limiter: &'a Limiter,
    tool: String,
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut state = self.limiter.lock();
        state.active = state.active.saturating_sub(1);
        if let Some(active) = state.active_by_tool.get_mut(&self.tool) {
            *active = active.saturating_sub(1);
            if *active == 0 {
                state.active_by_tool.remove(&self.tool);
            }
        }
        self.limiter.changed.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn a_permit_is_released_when_it_is_dropped() {
        let limiter = Limiter::new(1, 0);
        {
            let _permit = limiter.acquire("nmap", None);
            assert_eq!(limiter.lock().active, 1);
        }
        assert_eq!(limiter.lock().active, 0);
    }

    #[test]
    fn concurrent_callers_respect_the_limit() {
        let limiter = Arc::new(Limiter::new(2, 0));
        let peak = Arc::new(AtomicUsize::new(0));
        let current = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..6 {
            let limiter = limiter.clone();
            let peak = peak.clone();
            let current = current.clone();
            handles.push(std::thread::spawn(move || {
                let _permit = limiter.acquire("nmap", None);
                let now = current.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(30));
                current.fetch_sub(1, Ordering::SeqCst);
            }));
        }
        for handle in handles {
            handle.join().expect("thread");
        }
        assert!(peak.load(Ordering::SeqCst) <= 2, "{peak:?}");
    }

    #[test]
    fn a_start_rate_spaces_processes() {
        let limiter = Limiter::new(4, 2);
        let started = Instant::now();
        let first = limiter.acquire("nmap", None);
        let second = limiter.acquire("nmap", None);
        drop(first);
        drop(second);
        assert!(started.elapsed() < Duration::from_millis(500));
        let third = limiter.acquire("nmap", None);
        drop(third);
        assert!(started.elapsed() >= Duration::from_millis(900));
    }

    #[test]
    fn a_per_tool_rate_cannot_loosen_the_global_rate() {
        // Global budget exhausted even though the tool budget is wide open.
        assert!(!rate_allows(1, 1, 100, 0));
        // Global budget left, tool budget exhausted.
        assert!(!rate_allows(10, 1, 2, 2));
        assert!(rate_allows(10, 1, 2, 1));
        // Zero means unlimited on either side.
        assert!(rate_allows(0, 9_999, 0, 9_999));
    }
}
