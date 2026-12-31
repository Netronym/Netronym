//! The watchdog: a server that stops answering writes a dump of why and restarts.
//!
//! Adapted from TelltaleDNS `crates/telltale/src/watchdog.rs` (Apache-2.0 OR MIT, used under
//! MIT): the two checks, the stall tracker, the restart cap and the dump layout; translated and
//! modified (no stack capture, systemd pings, Netronym's log ring).
//!
//! ```toml
//! [watchdog]                     # restart needed to change
//! enabled = true
//! stall_secs = 60                # 10..=3600
//! action = "restart"             # restart | log
//! max_restarts_per_hour = 3      # 0..=100
//! ```
//!
//! One OS thread, `netronym-watchdog`, outside the Tokio runtime (a check that runs on what is
//! stuck cannot see it). Every 5 s it makes two checks: the runtime runs a spawned task, and the
//! first UDP listener answers the probe name (see [`crate::probes`]). A check that has not
//! passed for `stall_secs` means the server is stuck: the dump is written, and with
//! `action = "restart"` the process exits with status 70 for the supervisor to start it again,
//! at most `max_restarts_per_hour` times an hour. A stall that finds that limit used up gets the
//! dump, one error line, the same line once an hour while it lasts and one line when it ends by
//! itself: the server is left running, but not silent.
//!
//! The thread also pings systemd's watchdog (`WatchdogSec`, see [`crate::sdnotify`]) while it
//! runs, so a process that is frozen altogether is caught by systemd.
//!
//! Nothing here touches the query path.

use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::{error, info, warn};

/// Between two rounds of checks.
pub const CHECK_EVERY: Duration = Duration::from_secs(5);
/// How long one check waits for its answer.
pub const CHECK_WAIT: Duration = Duration::from_secs(2);
/// The exit status of a watchdog restart (`EX_SOFTWARE`), so a supervisor's log says why.
pub const EXIT_STATUS: i32 = 70;
/// Dumps kept under `<data_dir>/watchdog/`.
const KEEP_DUMPS: usize = 5;
/// Log lines in a dump.
const LOG_LINES: usize = 200;
const HOUR_SECS: u64 = 3600;
/// Restart times kept in the `restarts` file.
const KEEP_RESTARTS: usize = 64;
/// How often the log repeats that a server is still stuck after the restart limit was reached.
pub const REPEAT_EVERY: Duration = Duration::from_secs(HOUR_SECS);

fn yes() -> bool {
    true
}

fn default_stall() -> u64 {
    60
}

fn default_max_restarts() -> u32 {
    3
}

/// What the watchdog does about a stall.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum WatchdogAction {
    /// Write the dump, then exit with status 70.
    Restart,
    /// Write the dump and keep running.
    Log,
}

/// `[watchdog]` in `netronym.toml`.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct WatchdogConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default = "default_stall")]
    pub stall_secs: u64,
    #[serde(default = "default_action")]
    pub action: WatchdogAction,
    #[serde(default = "default_max_restarts")]
    pub max_restarts_per_hour: u32,
}

fn default_action() -> WatchdogAction {
    WatchdogAction::Restart
}

impl Default for WatchdogConfig {
    fn default() -> Self {
        WatchdogConfig {
            enabled: true,
            stall_secs: default_stall(),
            action: WatchdogAction::Restart,
            max_restarts_per_hour: default_max_restarts(),
        }
    }
}

impl WatchdogConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(10..=3600).contains(&self.stall_secs) {
            return Err("[watchdog] stall_secs must be 10 to 3600".into());
        }
        if self.max_restarts_per_hour > 100 {
            return Err("[watchdog] max_restarts_per_hour must be 0 to 100".into());
        }
        Ok(())
    }
}

/// What is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// The runtime runs a task.
    Runtime,
    /// The server's own UDP listener answers.
    Listener,
}

impl Check {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Runtime => "runtime",
            Self::Listener => "listener",
        }
    }

    const fn index(self) -> usize {
        match self {
            Self::Runtime => 0,
            Self::Listener => 1,
        }
    }

    /// What it means in the dump.
    pub const fn means(self) -> &'static str {
        match self {
            Self::Runtime => "the runtime did not run a task",
            Self::Listener => "the UDP listener did not answer its own probe",
        }
    }
}

/// A check that has gone too long without passing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stall {
    pub check: Check,
    pub silent: Duration,
}

/// When each check last passed.
#[derive(Debug)]
pub struct Tracker {
    stall: Duration,
    last: [Instant; 2],
    /// The listener check only counts once there is a listener to ask.
    listener: bool,
}

impl Tracker {
    /// Both checks count as passed at `start`: a server is never stuck before it has had
    /// `stall` to answer.
    pub fn new(start: Instant, stall: Duration) -> Self {
        Self {
            stall,
            last: [start; 2],
            listener: false,
        }
    }

    pub fn observe(&mut self, now: Instant, check: Check, passed: bool) {
        if check == Check::Listener {
            self.listener = true;
        }
        if passed {
            self.last[check.index()] = now;
        }
    }

    /// How long each active check has gone without passing.
    pub fn ages(&self, now: Instant) -> Vec<(Check, Duration)> {
        let mut v = vec![(Check::Runtime, now.saturating_duration_since(self.last[0]))];
        if self.listener {
            v.push((Check::Listener, now.saturating_duration_since(self.last[1])));
        }
        v
    }

    /// The check that has been silent longest, if one has reached the limit.
    pub fn stalled(&self, now: Instant) -> Option<Stall> {
        self.ages(now)
            .into_iter()
            .filter(|(_, silent)| *silent >= self.stall)
            .max_by_key(|(_, silent)| *silent)
            .map(|(check, silent)| Stall { check, silent })
    }
}

/// The two checks. A stub in tests.
pub trait Probes {
    /// Does the runtime run a task within `wait`?
    fn runtime(&mut self, wait: Duration) -> bool;
    /// Does the listener answer within `wait`? `None`: there is no UDP listener to ask.
    fn listener(&mut self, wait: Duration) -> Option<bool>;
}

/// The restart limit for the hour was used up when a stall began, so the watchdog leaves the
/// server running: the numbers behind that decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cap {
    /// Restarts in the hour before the stall.
    pub restarts: u32,
    /// `max_restarts_per_hour`.
    pub max: u32,
}

impl Cap {
    /// What the dump's first line, its action line and the log all lead with.
    pub const HEADLINE: &'static str = "restart cap reached; not restarting";

    fn numbers(self) -> String {
        format!(
            "{} restart{} in the last hour, [watchdog] max_restarts_per_hour = {}",
            self.restarts,
            if self.restarts == 1 { "" } else { "s" },
            self.max
        )
    }
}

/// Why a dump is written.
#[derive(Debug, Clone)]
pub struct Reason {
    pub stall: Stall,
    pub ages: Vec<(Check, Duration)>,
    pub limit: Duration,
    /// The process exits after the dump.
    pub restart: bool,
    /// Why it does not, when it could have: the restart limit for the hour is used up.
    pub cap: Option<Cap>,
}

/// Writes the dump. A stub in tests.
pub trait Evidence {
    fn dump(&mut self, why: &Reason, unix: u64) -> io::Result<PathBuf>;
}

/// What a round decided.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Quiet,
    /// A stall began: the dump is written (or could not be) and the server keeps running.
    Dumped(Option<PathBuf>),
    /// A stall began: the dump is written (or could not be) and the process should exit.
    Restart(Option<PathBuf>),
    /// A stall began and the restart limit for the hour is used up: the dump is written (or could
    /// not be), the server keeps running, and the log says it is not being restarted.
    CapReached {
        dump: Option<PathBuf>,
        cap: Cap,
    },
    /// The stall that reached the limit is still there an hour after the last word on it. No new
    /// dump (the rotation keeps only five, and a repeat would push out the ones that show how it
    /// began).
    StillCapped {
        silent: Duration,
        cap: Cap,
        dump: Option<PathBuf>,
    },
    /// The stall that reached the limit ended by itself: both checks pass again, `after` the
    /// stall was first reported, when the server had already been silent for `silent`.
    Recovered {
        after: Duration,
        silent: Duration,
    },
}

/// The settings of this run.
#[derive(Debug, Clone)]
pub struct Settings {
    pub stall: Duration,
    /// `action = "restart"`.
    pub restart: bool,
    pub max_restarts: u32,
    pub dir: PathBuf,
}

impl Settings {
    pub fn of(cfg: &WatchdogConfig, data_dir: &Path) -> Self {
        Self {
            stall: Duration::from_secs(cfg.stall_secs),
            restart: cfg.action == WatchdogAction::Restart,
            max_restarts: cfg.max_restarts_per_hour,
            dir: data_dir.join("watchdog"),
        }
    }
}

/// The watchdog's decisions, round by round.
pub struct Engine<P> {
    probes: P,
    tracker: Tracker,
    settings: Settings,
    /// A stall has been dealt with and no check has recovered since: no second dump.
    in_stall: bool,
    /// The stall now going on reached the restart limit.
    capped: Option<Capped>,
    /// Stalls of this run that reached the restart limit (a repeat of one is not another).
    cap_episodes: u64,
}

/// A stall that found the restart limit used up, while it lasts.
struct Capped {
    /// When it was first reported.
    since: Instant,
    /// How long the server had already been silent then (at least `stall_secs`).
    silent: Duration,
    /// When the log last said it was still there.
    said: Instant,
    cap: Cap,
    /// The dump written when it was first reported.
    dump: Option<PathBuf>,
}

impl<P: Probes> Engine<P> {
    pub fn new(probes: P, settings: Settings, start: Instant) -> Self {
        let tracker = Tracker::new(start, settings.stall);
        Self {
            probes,
            tracker,
            settings,
            in_stall: false,
            capped: None,
            cap_episodes: 0,
        }
    }

    /// One round: the checks, then what they mean. `unix` is the wall clock (the restart limit
    /// and the dump's name use it).
    pub fn tick(&mut self, now: Instant, unix: u64, evidence: &mut dyn Evidence) -> Outcome {
        let ran = self.probes.runtime(CHECK_WAIT);
        self.tracker.observe(now, Check::Runtime, ran);
        if let Some(answered) = self.probes.listener(CHECK_WAIT) {
            self.tracker.observe(now, Check::Listener, answered);
        }
        let ages = self.tracker.ages(now);
        publish_ages(&ages);
        let stalled = self.tracker.stalled(now);
        shared().stalled.store(stalled.is_some(), Ordering::Relaxed);
        let Some(stall) = stalled else {
            self.in_stall = false;
            // A stall that had found the restart limit used up is over: say so once.
            return match self.capped.take() {
                Some(c) => Outcome::Recovered {
                    after: now.saturating_duration_since(c.since),
                    silent: c.silent,
                },
                None => Outcome::Quiet,
            };
        };
        if self.in_stall {
            // A stall at the restart limit is not silent: the log says it is still there once an
            // hour (monotonic time, so a clock step cannot repeat it).
            return match &mut self.capped {
                Some(c) if now.saturating_duration_since(c.said) >= REPEAT_EVERY => {
                    c.said = now;
                    Outcome::StillCapped {
                        silent: stall.silent,
                        cap: c.cap,
                        dump: c.dump.clone(),
                    }
                }
                _ => Outcome::Quiet,
            };
        }
        self.in_stall = true;
        let recent = recent_restarts(&self.settings.dir, unix);
        let allowed = recent < self.settings.max_restarts;
        let restart = self.settings.restart && allowed;
        let cap = (self.settings.restart && !allowed).then_some(Cap {
            restarts: recent,
            max: self.settings.max_restarts,
        });
        let why = Reason {
            stall,
            ages,
            limit: self.settings.stall,
            restart,
            cap,
        };
        let path = match evidence.dump(&why, unix) {
            Ok(p) => Some(p),
            Err(e) => {
                warn!("the watchdog's dump was not written: {e}");
                None
            }
        };
        shared().last_action.store(unix, Ordering::Relaxed);
        if restart {
            record_restart(&self.settings.dir, unix);
            Outcome::Restart(path)
        } else if let Some(cap) = cap {
            // The server stays, and the log, the dump's first line and the counter say why. The
            // decision is made once per stall.
            self.capped = Some(Capped {
                since: now,
                silent: stall.silent,
                said: now,
                cap,
                dump: path.clone(),
            });
            self.cap_episodes += 1;
            shared()
                .cap_reached
                .store(self.cap_episodes, Ordering::Relaxed);
            Outcome::CapReached { dump: path, cap }
        } else {
            Outcome::Dumped(path)
        }
    }
}

// ---- the restart limit ------------------------------------------------------------------------

const RESTARTS_FILE: &str = "restarts";

/// Unix times of the watchdog's restarts, newest last.
fn read_restarts(dir: &Path) -> Vec<u64> {
    fs::read_to_string(dir.join(RESTARTS_FILE))
        .map(|t| t.lines().filter_map(|l| l.trim().parse().ok()).collect())
        .unwrap_or_default()
}

/// Restarts in the hour before `unix`.
pub fn recent_restarts(dir: &Path, unix: u64) -> u32 {
    let n = read_restarts(dir)
        .into_iter()
        .filter(|t| t.saturating_add(HOUR_SECS) > unix && *t <= unix.saturating_add(HOUR_SECS))
        .count();
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Remembers a restart, for the limit and for the next start's log line. Best effort: with a
/// read-only data directory the limit cannot hold, and the restart still happens.
fn record_restart(dir: &Path, unix: u64) {
    let mut all = read_restarts(dir);
    all.push(unix);
    let skip = all.len().saturating_sub(KEEP_RESTARTS);
    let text = all.iter().skip(skip).fold(String::new(), |mut s, t| {
        let _ = writeln!(s, "{t}");
        s
    });
    if let Err(e) = make_dir(dir).and_then(|()| write_private(&dir.join(RESTARTS_FILE), &text)) {
        warn!("the watchdog could not record its restart: {e}");
    }
}

/// Unix times of the restarts the watchdog made (the last 64), oldest first.
pub fn restarts(data_dir: &Path) -> Vec<u64> {
    read_restarts(&data_dir.join("watchdog"))
}

/// The last restart (Unix seconds) and how many there were within `within` of now.
pub fn recent_restart(data_dir: &Path, within: Duration) -> Option<(u64, u32)> {
    let now = unix_now();
    let times: Vec<u64> = read_restarts(&data_dir.join("watchdog"))
        .into_iter()
        .filter(|t| t.saturating_add(within.as_secs()) > now)
        .collect();
    let last = *times.last()?;
    Some((last, u32::try_from(times.len()).unwrap_or(u32::MAX)))
}

// ---- status and metrics -----------------------------------------------------------------------

/// What the thread publishes for the API and the metrics.
struct Shared {
    enabled: AtomicBool,
    /// Seconds since each check last passed; `u64::MAX`: not checked.
    ages: [AtomicU64; 2],
    last_action: AtomicU64,
    /// Stalls that found the restart limit used up.
    cap_reached: AtomicU64,
    stalled: AtomicBool,
    restart: AtomicBool,
    stall_secs: AtomicU64,
    max_restarts: AtomicU32,
    systemd: AtomicBool,
    dir: Mutex<Option<PathBuf>>,
}

impl Shared {
    const fn new() -> Self {
        Self {
            enabled: AtomicBool::new(false),
            ages: [AtomicU64::new(u64::MAX), AtomicU64::new(u64::MAX)],
            last_action: AtomicU64::new(0),
            cap_reached: AtomicU64::new(0),
            stalled: AtomicBool::new(false),
            restart: AtomicBool::new(true),
            stall_secs: AtomicU64::new(60),
            max_restarts: AtomicU32::new(3),
            systemd: AtomicBool::new(false),
            dir: Mutex::new(None),
        }
    }
}

fn shared() -> &'static Shared {
    static S: OnceLock<Shared> = OnceLock::new();
    S.get_or_init(Shared::new)
}

fn publish_ages(ages: &[(Check, Duration)]) {
    for (c, d) in ages {
        shared().ages[c.index()].store(d.as_secs(), Ordering::Relaxed);
    }
}

/// One check's age in [`WatchdogStatus`].
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WatchdogCheck {
    /// `runtime` or `listener`.
    pub check: String,
    /// Seconds since it last passed.
    pub age_secs: u64,
}

/// The watchdog at a glance.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct WatchdogStatus {
    pub enabled: bool,
    /// `restart` or `log`.
    pub action: String,
    pub stall_secs: u64,
    pub max_restarts_per_hour: u32,
    pub checks: Vec<WatchdogCheck>,
    /// A check has not passed for `stall_secs` and the server was not restarted.
    pub stalled: bool,
    pub restarts_last_hour: u32,
    /// Unix seconds of the last restart the watchdog made.
    pub last_restart: Option<u64>,
    /// The newest dump's file name, in `<data_dir>/watchdog/`.
    pub last_dump: Option<String>,
    /// Stalls of this run that found the restart limit used up.
    pub cap_reached_total: u64,
    /// systemd's watchdog is asked for pings.
    pub systemd_watchdog: bool,
}

pub fn status() -> WatchdogStatus {
    let s = shared();
    let dir = s.dir.lock().unwrap_or_else(PoisonError::into_inner).clone();
    let checks = [Check::Runtime, Check::Listener]
        .into_iter()
        .filter_map(|c| {
            let age = s.ages[c.index()].load(Ordering::Relaxed);
            (age != u64::MAX).then(|| WatchdogCheck {
                check: c.name().to_owned(),
                age_secs: age,
            })
        })
        .collect();
    let now = unix_now();
    WatchdogStatus {
        enabled: s.enabled.load(Ordering::Relaxed),
        action: if s.restart.load(Ordering::Relaxed) {
            "restart"
        } else {
            "log"
        }
        .to_owned(),
        stall_secs: s.stall_secs.load(Ordering::Relaxed),
        max_restarts_per_hour: s.max_restarts.load(Ordering::Relaxed),
        checks,
        stalled: s.stalled.load(Ordering::Relaxed),
        restarts_last_hour: dir.as_ref().map_or(0, |d| recent_restarts(d, now)),
        last_restart: dir.as_ref().and_then(|d| read_restarts(d).last().copied()),
        last_dump: dir
            .as_ref()
            .and_then(|d| dump_names_newest_first(d).into_iter().next()),
        cap_reached_total: s.cap_reached.load(Ordering::Relaxed),
        systemd_watchdog: s.systemd.load(Ordering::Relaxed),
    }
}

/// `netronym_watchdog_*` in the Prometheus text format.
pub fn render_metrics(out: &mut String) {
    render_from(shared(), out);
}

fn render_from(s: &Shared, out: &mut String) {
    let enabled = s.enabled.load(Ordering::Relaxed);
    let _ = writeln!(
        out,
        "# HELP netronym_watchdog_enabled 1 while the watchdog watches this server ([watchdog] enabled).\n\
         # TYPE netronym_watchdog_enabled gauge\n\
         netronym_watchdog_enabled {}",
        u8::from(enabled)
    );
    if !enabled {
        return;
    }
    let _ = writeln!(
        out,
        "# HELP netronym_watchdog_check_age_seconds Seconds since each of the watchdog's checks last passed \
         (runtime: it ran a task; listener: the UDP listener answered its own probe). Near stall_secs, \
         the server is about to be called stuck.\n\
         # TYPE netronym_watchdog_check_age_seconds gauge"
    );
    for c in [Check::Runtime, Check::Listener] {
        let age = s.ages[c.index()].load(Ordering::Relaxed);
        if age != u64::MAX {
            let _ = writeln!(
                out,
                "netronym_watchdog_check_age_seconds{{check=\"{}\"}} {age}",
                c.name()
            );
        }
    }
    let _ = writeln!(
        out,
        "# HELP netronym_watchdog_last_action_timestamp_seconds Unix time of the watchdog's last dump or restart, 0 for none.\n\
         # TYPE netronym_watchdog_last_action_timestamp_seconds gauge\n\
         netronym_watchdog_last_action_timestamp_seconds {}\n\
         # HELP netronym_watchdog_restart_cap_reached_total Stalls of this run that found the restart limit for the hour used up, \
         so the watchdog wrote its dump and left the server running.\n\
         # TYPE netronym_watchdog_restart_cap_reached_total counter\n\
         netronym_watchdog_restart_cap_reached_total {}",
        s.last_action.load(Ordering::Relaxed),
        s.cap_reached.load(Ordering::Relaxed)
    );
}

// ---- the real checks --------------------------------------------------------------------------

/// What the handle and the thread share.
struct Control {
    stop: AtomicBool,
    /// The runtime, once attached, and when.
    runtime: Mutex<Option<(tokio::runtime::Handle, Instant)>>,
    udp: Mutex<Option<SocketAddr>>,
}

/// The runtime check and the UDP check of a running server.
struct Live {
    handle: tokio::runtime::Handle,
    control: Arc<Control>,
}

impl Probes for Live {
    fn runtime(&mut self, wait: Duration) -> bool {
        let (tx, rx) = std::sync::mpsc::channel();
        // A stuck runtime never runs this; the task waits in its queue and the check times out.
        self.handle.spawn(async move {
            let _ = tx.send(());
        });
        rx.recv_timeout(wait).is_ok()
    }

    fn listener(&mut self, wait: Duration) -> Option<bool> {
        let addr = (*self
            .control
            .udp
            .lock()
            .unwrap_or_else(PoisonError::into_inner))?;
        Some(crate::probes::ask_udp_blocking(
            addr,
            &crate::probes::probe_name(),
            wait,
        ))
    }
}

// ---- the dump ---------------------------------------------------------------------------------

/// One thread of the process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreadRow {
    pub tid: u64,
    pub name: String,
    pub state: char,
    /// What the kernel says it waits in (`futex_wait_queue`, `do_epoll_wait`, `0` for none).
    pub wchan: String,
    /// The system call it is in, by number (`running` when it is not in one).
    pub syscall: String,
    pub utime: u64,
    pub stime: u64,
}

/// What a dump holds.
#[derive(Debug, Clone, Default)]
pub struct Report {
    /// The restart limit was used up: the first line says so.
    pub capped: bool,
    pub time: String,
    pub reason: Vec<String>,
    pub build: String,
    pub uptime_secs: u64,
    pub process: Vec<String>,
    pub threads: Vec<ThreadRow>,
    /// What to do to see the stacks (they are not captured).
    pub stacks: String,
    pub log: Vec<String>,
}

/// The dump as text.
pub fn render_report(r: &Report) -> String {
    let mut s = String::new();
    if r.capped {
        let _ = writeln!(s, "Netronym watchdog dump: {}", Cap::HEADLINE);
    } else {
        let _ = writeln!(s, "Netronym watchdog dump");
    }
    let _ = writeln!(s, "time: {}", r.time);
    let _ = writeln!(s, "build: {}", r.build);
    let _ = writeln!(s, "uptime: {} s", r.uptime_secs);
    let _ = writeln!(s, "\n== why");
    for l in &r.reason {
        let _ = writeln!(s, "{l}");
    }
    let _ = writeln!(s, "\n== process");
    for l in &r.process {
        let _ = writeln!(s, "{l}");
    }
    let _ = writeln!(
        s,
        "\n== threads ({}): id, name, state, kernel wait, syscall, user ticks, system ticks",
        r.threads.len()
    );
    for t in &r.threads {
        let _ = writeln!(
            s,
            "{} {} {} {} {} {} {}",
            t.tid, t.name, t.state, t.wchan, t.syscall, t.utime, t.stime
        );
    }
    let _ = writeln!(s, "\n== stacks");
    let _ = writeln!(s, "{}", r.stacks);
    let _ = writeln!(s, "\n== log, last {} lines", r.log.len());
    for l in &r.log {
        let _ = writeln!(s, "{l}");
    }
    s
}

/// `/proc/self/task`: every thread with its state. Empty off Linux.
pub fn thread_rows() -> Vec<ThreadRow> {
    let Ok(dir) = fs::read_dir("/proc/self/task") else {
        return Vec::new();
    };
    let mut rows: Vec<ThreadRow> = dir
        .flatten()
        .filter_map(|e| {
            let tid: u64 = e.file_name().to_str()?.parse().ok()?;
            let base = e.path();
            let read = |f: &str| fs::read_to_string(base.join(f)).map(|t| t.trim().to_owned());
            let stat = read("stat").ok()?;
            let (state, utime, stime) = parse_stat(&stat)?;
            let syscall = read("syscall")
                .ok()
                .and_then(|s| s.split_whitespace().next().map(str::to_owned))
                .unwrap_or_else(|| "?".to_owned());
            Some(ThreadRow {
                tid,
                name: read("comm").unwrap_or_default(),
                state,
                wchan: read("wchan").unwrap_or_else(|_| "?".to_owned()),
                syscall,
                utime,
                stime,
            })
        })
        .collect();
    rows.sort_by_key(|r| r.tid);
    rows
}

/// The state and CPU ticks from a `/proc/<pid>/task/<tid>/stat` line. The name sits in
/// parentheses and can hold spaces and parentheses itself, so the fields start after the last `)`.
pub fn parse_stat(stat: &str) -> Option<(char, u64, u64)> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    // After the name: state (field 3), ..., utime (14), stime (15).
    Some((
        f.first()?.chars().next()?,
        f.get(11)?.parse().ok()?,
        f.get(12)?.parse().ok()?,
    ))
}

/// A few lines of `/proc/self/status`, the load average, and what the runtime says of itself.
fn process_lines(runtime: Option<&tokio::runtime::Handle>) -> Vec<String> {
    let mut v = Vec::new();
    if let Ok(t) = fs::read_to_string("/proc/self/status") {
        for l in t.lines() {
            if [
                "Threads:",
                "VmRSS:",
                "VmHWM:",
                "VmSize:",
                "voluntary_ctxt_switches:",
            ]
            .iter()
            .any(|k| l.starts_with(k))
            {
                v.push(l.split_whitespace().collect::<Vec<_>>().join(" "));
            }
        }
    }
    if let Ok(t) = fs::read_to_string("/proc/loadavg") {
        v.push(format!("load average: {}", t.trim()));
    }
    if let Some(rt) = runtime {
        v.push(runtime_line(rt));
    }
    v
}

/// What the runtime says of itself: its workers, the tasks alive, and the tasks waiting in its
/// global queue (where a task started from outside waits for a worker). They are atomic reads
/// that spawn nothing and need no worker, so they answer for a stuck runtime: workers, tasks
/// waiting and nothing running is a wedge at a glance, with the thread table showing where each
/// worker is.
pub fn runtime_line(rt: &tokio::runtime::Handle) -> String {
    let m = rt.metrics();
    format!(
        "runtime workers: {}, tasks alive: {}, waiting in the global queue: {}",
        m.num_workers(),
        m.num_alive_tasks(),
        m.global_queue_depth()
    )
}

/// The dump of a running server.
struct Writer {
    dir: PathBuf,
    started: Instant,
    /// The runtime the server runs on (its numbers go in the dump).
    runtime: Option<tokio::runtime::Handle>,
}

impl Evidence for Writer {
    fn dump(&mut self, why: &Reason, unix: u64) -> io::Result<PathBuf> {
        let report = self.report(why, unix);
        write_dump(&self.dir, unix, &render_report(&report))
    }
}

fn time_text(unix: u64) -> String {
    i64::try_from(unix)
        .ok()
        .and_then(|s| jiff::Timestamp::from_second(s).ok())
        .map_or_else(|| unix.to_string(), |t| t.to_string())
}

impl Writer {
    fn report(&self, why: &Reason, unix: u64) -> Report {
        let mut reason = vec![format!(
            "{}: {} for {} s (limit {} s)",
            why.stall.check.name(),
            why.stall.check.means(),
            why.stall.silent.as_secs(),
            why.limit.as_secs()
        )];
        let passed: Vec<String> = why
            .ages
            .iter()
            .map(|(c, d)| format!("{} last passed {} s ago", c.name(), d.as_secs()))
            .collect();
        reason.push(passed.join("; "));
        reason.push(if why.restart {
            format!(
                "action: the process exits with status {EXIT_STATUS} for its supervisor to restart"
            )
        } else if let Some(cap) = why.cap {
            format!(
                "action: the server keeps running ({}: {})",
                Cap::HEADLINE,
                cap.numbers()
            )
        } else {
            "action: the server keeps running ([watchdog] action = \"log\")".to_owned()
        });
        let stacks = if why.restart {
            "not captured; with [watchdog] action = \"log\" the process stays and the stacks can be read".to_owned()
        } else {
            format!(
                "not captured; to see where each thread is: gdb -p {} -batch -ex 'thread apply all bt'",
                std::process::id()
            )
        };
        let (log, busy) = match crate::logring::try_lines(LOG_LINES, Duration::from_secs(1)) {
            Some(l) => (l, false),
            None => (Vec::new(), true),
        };
        Report {
            capped: why.cap.is_some(),
            time: time_text(unix),
            reason,
            build: format!(
                "{} ({}-{})",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
            uptime_secs: self.started.elapsed().as_secs(),
            process: {
                let mut p = process_lines(self.runtime.as_ref());
                if busy {
                    p.push("log lines: the log ring was busy, none included".to_owned());
                }
                p
            },
            threads: thread_rows(),
            stacks,
            log,
        }
    }
}

/// Writes `text` to `path`, replacing it, mode 0640 where the platform has modes.
fn write_private(path: &Path, text: &str) -> io::Result<()> {
    let mut o = fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o640);
    o.open(path)?.write_all(text.as_bytes())
}

/// `<dir>/dump-<unix time>.txt` (the directory 0750, the file 0640), then only the newest
/// [`KEEP_DUMPS`] are kept.
pub fn write_dump(dir: &Path, unix: u64, text: &str) -> io::Result<PathBuf> {
    make_dir(dir)?;
    let path = dir.join(format!("dump-{unix:012}.txt"));
    write_private(&path, text)?;
    prune(dir);
    Ok(path)
}

/// Removes all but the newest [`KEEP_DUMPS`] dumps (the names sort by time).
fn prune(dir: &Path) {
    let mut names = dump_names(dir);
    names.sort();
    let extra = names.len().saturating_sub(KEEP_DUMPS);
    for n in names.into_iter().take(extra) {
        let _ = fs::remove_file(dir.join(n));
    }
}

/// The names of the dumps in `dir`.
fn dump_names(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .map(|d| {
            d.flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .filter(|n| {
                    n.starts_with("dump-")
                        && Path::new(n)
                            .extension()
                            .is_some_and(|e| e.eq_ignore_ascii_case("txt"))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn dump_names_newest_first(dir: &Path) -> Vec<String> {
    let mut n = dump_names(dir);
    n.sort_by(|a, b| b.cmp(a));
    n
}

/// The dumps under `<data_dir>/watchdog/`, newest first.
pub fn dumps(data_dir: &Path) -> Vec<PathBuf> {
    let dir = data_dir.join("watchdog");
    dump_names_newest_first(&dir)
        .into_iter()
        .map(|n| dir.join(n))
        .collect()
}

/// `dir`, `0750` where the platform has modes.
fn make_dir(dir: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o750);
    b.create(dir)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

// ---- the thread -------------------------------------------------------------------------------

/// The watchdog thread's handle.
pub struct Watchdog {
    control: Arc<Control>,
}

/// Starts the watchdog thread. It checks nothing until [`Watchdog::attach`]; it pings systemd's
/// watchdog from the start (when systemd asks for it), so a slow start-up is covered too. With
/// `enabled = false` it only pings systemd, and when nothing asks for that no thread starts.
pub fn spawn(cfg: &WatchdogConfig, data_dir: &Path) -> Watchdog {
    let s = shared();
    let settings = Settings::of(cfg, data_dir);
    let systemd = crate::sdnotify::watchdog_interval();
    s.enabled.store(cfg.enabled, Ordering::Relaxed);
    s.restart.store(settings.restart, Ordering::Relaxed);
    s.stall_secs.store(cfg.stall_secs, Ordering::Relaxed);
    s.max_restarts
        .store(cfg.max_restarts_per_hour, Ordering::Relaxed);
    s.systemd.store(systemd.is_some(), Ordering::Relaxed);
    *s.dir.lock().unwrap_or_else(PoisonError::into_inner) = Some(settings.dir.clone());
    s.last_action.store(
        dump_names(&settings.dir)
            .iter()
            .filter_map(|n| {
                fs::metadata(settings.dir.join(n))
                    .and_then(|m| m.modified())
                    .ok()
            })
            .filter_map(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .max()
            .unwrap_or(0),
        Ordering::Relaxed,
    );
    note_previous_restart(&settings.dir, data_dir, unix_now());
    let control = Arc::new(Control {
        stop: AtomicBool::new(false),
        runtime: Mutex::new(None),
        udp: Mutex::new(None),
    });
    let handle = Watchdog {
        control: control.clone(),
    };
    if !cfg.enabled && systemd.is_none() {
        return handle;
    }
    // Rounds are 5 s apart, or closer when systemd wants pings more often.
    let every = systemd.map_or(CHECK_EVERY, |i| {
        (i / 2).clamp(Duration::from_millis(100), CHECK_EVERY)
    });
    let enabled = cfg.enabled;
    let started = Instant::now();
    let thread = std::thread::Builder::new()
        .name("netronym-watchdog".to_owned())
        .spawn(move || {
            run_thread(
                &control,
                settings,
                enabled,
                systemd.is_some(),
                started,
                every,
            )
        });
    match thread {
        Ok(_) if enabled => {
            info!("the watchdog is on: a server that stops answering writes a dump and restarts")
        }
        Ok(_) => info!("the watchdog is off; only systemd's watchdog is answered"),
        Err(e) => warn!("the watchdog could not start: {e}"),
    }
    handle
}

impl Watchdog {
    /// The runtime is up: the checks begin (the clock starts now).
    pub fn attach(&self, rt: tokio::runtime::Handle) {
        *self
            .control
            .runtime
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some((rt, Instant::now()));
    }

    /// The first UDP listener to ask (an address a client can reach).
    pub fn set_udp(&self, addr: SocketAddr) {
        *self
            .control
            .udp
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(crate::probes::reachable(addr));
    }

    /// Ends the checks and the pings, so a shutdown that takes a while is never a stall.
    pub fn stop(&self) {
        self.control.stop.store(true, Ordering::Relaxed);
    }
}

fn run_thread(
    control: &Arc<Control>,
    settings: Settings,
    enabled: bool,
    ping: bool,
    started: Instant,
    every: Duration,
) {
    let mut engine: Option<Engine<Live>> = None;
    let mut writer = Writer {
        dir: settings.dir.clone(),
        started,
        runtime: None,
    };
    loop {
        // Waits in slices of at most a second, so a shutdown ends it at once.
        let slice = every.min(Duration::from_secs(1));
        let mut waited = Duration::ZERO;
        while waited < every {
            std::thread::sleep(slice);
            waited += slice;
            if control.stop.load(Ordering::Relaxed) {
                return;
            }
        }
        if ping {
            crate::sdnotify::notify("WATCHDOG=1");
        }
        if !enabled {
            continue;
        }
        if engine.is_none() {
            let attached = control
                .runtime
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            if let Some((handle, at)) = attached {
                writer.runtime = Some(handle.clone());
                engine = Some(Engine::new(
                    Live {
                        handle,
                        control: control.clone(),
                    },
                    settings.clone(),
                    at,
                ));
            }
        }
        let Some(engine) = engine.as_mut() else {
            continue;
        };
        let outcome = engine.tick(Instant::now(), unix_now(), &mut writer);
        announce(&outcome);
        if matches!(outcome, Outcome::Restart(_)) && !control.stop.load(Ordering::Relaxed) {
            // The line goes to standard error, which is not buffered; the log file's writer gets
            // a moment to catch up before the process ends.
            eprintln!(
                "netronym watchdog: the server stopped answering; the process exits with status {EXIT_STATUS}"
            );
            std::thread::sleep(Duration::from_millis(200));
            std::process::exit(EXIT_STATUS);
        }
    }
}

/// What the log says of a round. An ordinary `tracing` call from the watchdog's own thread: it
/// needs nothing from the runtime, so it is said even while the runtime is stuck.
pub fn announce(outcome: &Outcome) {
    match outcome {
        Outcome::Quiet => {}
        Outcome::Dumped(path) => error!(
            dump = ?path,
            "the server stopped answering: the watchdog wrote its dump and the server keeps running"
        ),
        Outcome::Restart(path) => error!(
            dump = ?path,
            "the server stopped answering: the watchdog wrote its dump and restarts the process"
        ),
        Outcome::CapReached { dump, cap } => error!(
            dump = ?dump,
            "{}: the server stopped answering and the watchdog has restarted it as often as it may ({}); \
             it keeps running and still does not answer",
            Cap::HEADLINE,
            cap.numbers()
        ),
        Outcome::StillCapped { silent, cap, dump } => error!(
            dump = ?dump,
            "{}: the server has not answered for {} s ({} when this began). The watchdog decides once \
             per stall and does not look again; this line repeats every hour while it lasts",
            Cap::HEADLINE,
            silent.as_secs(),
            cap.numbers()
        ),
        // A stall is reported only once it has lasted `stall_secs`, so the time since the report
        // understates the outage by that much: both are said.
        Outcome::Recovered { after, silent } => info!(
            "the server answers again: the stall the watchdog reported at its restart limit ended by \
             itself {} s after it was reported (it had not answered for {} s then, so about {} s \
             without answering)",
            after.as_secs(),
            silent.as_secs(),
            after.saturating_add(*silent).as_secs()
        ),
    }
}

/// Says in the log when the previous run was restarted by the watchdog (within 10 minutes).
fn note_previous_restart(dir: &Path, data_dir: &Path, unix: u64) {
    if let Some(t) = read_restarts(dir).last().copied()
        && t.saturating_add(600) > unix
    {
        let dump = dumps(data_dir)
            .into_iter()
            .next()
            .map_or_else(|| "none".to_owned(), |p| p.display().to_string());
        warn!(
            "started again after a watchdog restart at {}; dump: {dump}",
            time_text(t)
        );
    }
}

/// Debug builds only: `NETRONYM_TEST_WEDGE_AFTER_SECS=n` blocks every runtime worker `n` seconds
/// after this call, as a deadlock would, for `NETRONYM_TEST_WEDGE_SECS` seconds (default an
/// hour). The UDP listener has threads of its own, so the runtime check is the one that fails.
#[cfg(debug_assertions)]
pub fn test_wedge(handle: &tokio::runtime::Handle) {
    let Some(after) = std::env::var("NETRONYM_TEST_WEDGE_AFTER_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
    else {
        return;
    };
    let hold = std::env::var("NETRONYM_TEST_WEDGE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(3600);
    let handle = handle.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(after));
        let until = wedge_deadline(Instant::now(), hold);
        // More tasks than any runtime has workers: each holds a worker until `until`, and the
        // ones still queued then find it passed and end at once.
        for _ in 0..512 {
            handle.spawn(async move {
                std::thread::sleep(until.saturating_duration_since(Instant::now()))
            });
        }
    });
}

/// When a wedge that begins at `now` and lasts `hold_secs` ends. The value comes from the
/// environment, so one too big for an `Instant` is a very long wedge (a hundred years), never a
/// panic.
#[cfg(debug_assertions)]
fn wedge_deadline(now: Instant, hold_secs: u64) -> Instant {
    now.checked_add(Duration::from_secs(hold_secs))
        .or_else(|| now.checked_add(Duration::from_secs(100 * 365 * 24 * 3600)))
        .unwrap_or(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    const STALL: Duration = Duration::from_secs(60);

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    #[test]
    fn a_check_is_stuck_once_it_has_not_passed_for_the_limit() {
        let t0 = Instant::now();
        let mut tracker = Tracker::new(t0, STALL);
        assert_eq!(tracker.stalled(t0 + secs(59)), None, "not yet");
        let stall = tracker.stalled(t0 + secs(60)).expect("at the limit");
        assert_eq!((stall.check, stall.silent), (Check::Runtime, secs(60)));
        tracker.observe(t0 + secs(60), Check::Runtime, true);
        assert_eq!(tracker.stalled(t0 + secs(100)), None);
        assert!(tracker.stalled(t0 + secs(120)).is_some());
        // A failure alone changes nothing: only passes move the clock.
        tracker.observe(t0 + secs(110), Check::Runtime, false);
        assert!(tracker.stalled(t0 + secs(120)).is_some());
    }

    #[test]
    fn the_listener_counts_only_once_observed_and_the_longest_silence_is_named() {
        let t0 = Instant::now();
        let mut tracker = Tracker::new(t0, STALL);
        assert_eq!(tracker.ages(t0 + secs(10)).len(), 1);
        tracker.observe(t0 + secs(5), Check::Runtime, true);
        tracker.observe(t0 + secs(5), Check::Listener, false);
        assert_eq!(tracker.ages(t0 + secs(10)).len(), 2);
        tracker.observe(t0 + secs(50), Check::Runtime, true);
        let stall = tracker
            .stalled(t0 + secs(70))
            .expect("the listener never passed");
        assert_eq!((stall.check, stall.silent), (Check::Listener, secs(70)));
    }

    struct Stub {
        runtime: bool,
        listener: Option<bool>,
    }

    impl Probes for Stub {
        fn runtime(&mut self, _wait: Duration) -> bool {
            self.runtime
        }
        fn listener(&mut self, _wait: Duration) -> Option<bool> {
            self.listener
        }
    }

    #[derive(Default)]
    struct Recorder {
        dumps: Vec<Reason>,
        fail: bool,
    }

    impl Evidence for Recorder {
        fn dump(&mut self, why: &Reason, _unix: u64) -> io::Result<PathBuf> {
            self.dumps.push(why.clone());
            if self.fail {
                Err(io::Error::other("disk full"))
            } else {
                Ok(PathBuf::from("dump-test.txt"))
            }
        }
    }

    fn settings(dir: &Path, restart: bool, max_restarts: u32) -> Settings {
        Settings {
            stall: STALL,
            restart,
            max_restarts,
            dir: dir.to_path_buf(),
        }
    }

    fn engine(
        dir: &Path,
        runtime: bool,
        listener: Option<bool>,
        restart: bool,
        max: u32,
        t0: Instant,
    ) -> Engine<Stub> {
        Engine::new(Stub { runtime, listener }, settings(dir, restart, max), t0)
    }

    /// Rounds every 5 s from `from` to `until` seconds; the outcomes that were not quiet.
    fn rounds(
        e: &mut Engine<Stub>,
        ev: &mut Recorder,
        t0: Instant,
        unix0: u64,
        from: u64,
        until: u64,
    ) -> Vec<(u64, Outcome)> {
        (from / 5..=until / 5)
            .filter_map(|n| {
                let at = n * 5;
                match e.tick(t0 + secs(at), unix0 + at, ev) {
                    Outcome::Quiet => None,
                    other => Some((at, other)),
                }
            })
            .collect()
    }

    #[test]
    fn a_healthy_server_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = Instant::now();
        let mut e = engine(dir.path(), true, Some(true), true, 3, t0);
        let mut ev = Recorder::default();
        assert!(rounds(&mut e, &mut ev, t0, 1_000_000, 5, 600).is_empty());
        assert!(ev.dumps.is_empty());
    }

    #[test]
    fn a_stuck_runtime_is_dumped_once_then_restarted_and_the_restart_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = Instant::now();
        let mut e = engine(dir.path(), false, Some(true), true, 3, t0);
        let mut ev = Recorder::default();
        let outcomes = rounds(&mut e, &mut ev, t0, 1_000_000, 5, 300);
        assert_eq!(outcomes.len(), 1, "one dump for the stall: {outcomes:?}");
        assert_eq!(outcomes[0].0, 60);
        assert!(matches!(outcomes[0].1, Outcome::Restart(Some(_))));
        assert_eq!(ev.dumps[0].stall.check, Check::Runtime);
        assert!(ev.dumps[0].restart);
        assert_eq!(recent_restarts(dir.path(), 1_000_100), 1);
    }

    #[test]
    fn a_listener_that_stops_answering_counts_while_the_runtime_runs() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = Instant::now();
        let mut e = engine(dir.path(), true, Some(false), true, 3, t0);
        let mut ev = Recorder::default();
        assert_eq!(rounds(&mut e, &mut ev, t0, 1_000_000, 5, 120).len(), 1);
        assert_eq!(ev.dumps[0].stall.check, Check::Listener);
    }

    #[test]
    fn action_log_dumps_and_keeps_running_and_a_second_stall_gets_its_own_dump() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = Instant::now();
        let mut e = engine(dir.path(), false, None, false, 3, t0);
        let mut ev = Recorder::default();
        let outcomes = rounds(&mut e, &mut ev, t0, 1_000_000, 5, 300);
        assert_eq!(outcomes.len(), 1);
        assert!(matches!(outcomes[0].1, Outcome::Dumped(Some(_))));
        assert!(!ev.dumps[0].restart && ev.dumps[0].cap.is_none());
        assert_eq!(recent_restarts(dir.path(), 1_000_300), 0);
        // It recovers for a round, then sticks again.
        e.probes.runtime = true;
        assert_eq!(e.tick(t0 + secs(305), 1_000_305, &mut ev), Outcome::Quiet);
        e.probes.runtime = false;
        assert_eq!(rounds(&mut e, &mut ev, t0, 1_000_000, 310, 600).len(), 1);
        assert_eq!(ev.dumps.len(), 2);
    }

    #[test]
    fn the_restart_limit_turns_a_restart_into_a_capped_dump_and_an_hour_later_it_restarts_again() {
        let dir = tempfile::tempdir().unwrap();
        record_restart(dir.path(), 1_000_000 - 1800);
        record_restart(dir.path(), 1_000_000 - 600);
        let t0 = Instant::now();
        let mut e = engine(dir.path(), false, None, true, 2, t0);
        let mut ev = Recorder::default();
        let outcomes = rounds(&mut e, &mut ev, t0, 1_000_000, 5, 100);
        assert!(
            matches!(outcomes[0].1, Outcome::CapReached { dump: Some(_), .. }),
            "{outcomes:?}"
        );
        assert!(!ev.dumps[0].restart);
        assert_eq!(
            ev.dumps[0].cap,
            Some(Cap {
                restarts: 2,
                max: 2
            })
        );
        // Restarts older than an hour do not count.
        let mut e = engine(dir.path(), false, None, true, 2, t0);
        let outcomes = rounds(
            &mut e,
            &mut Recorder::default(),
            t0,
            1_000_000 + 4000,
            5,
            100,
        );
        assert!(matches!(outcomes[0].1, Outcome::Restart(_)));
    }

    #[test]
    fn zero_restarts_per_hour_never_restarts() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = Instant::now();
        let mut e = engine(dir.path(), false, None, true, 0, t0);
        let outcomes = rounds(&mut e, &mut Recorder::default(), t0, 1_000_000, 5, 100);
        assert!(matches!(outcomes[0].1, Outcome::CapReached { .. }));
    }

    #[test]
    fn a_dump_that_cannot_be_written_still_restarts_the_server() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = Instant::now();
        let mut e = engine(dir.path(), false, None, true, 3, t0);
        let mut ev = Recorder {
            fail: true,
            ..Recorder::default()
        };
        let outcomes = rounds(&mut e, &mut ev, t0, 1_000_000, 5, 100);
        assert_eq!(outcomes[0].1, Outcome::Restart(None));
    }

    #[test]
    fn at_the_cap_the_stall_is_repeated_hourly_without_new_dumps_and_recovery_is_reported_once() {
        let dir = tempfile::tempdir().unwrap();
        let t0 = Instant::now();
        let mut e = engine(dir.path(), false, None, true, 0, t0);
        let mut ev = Recorder::default();
        let outcomes = rounds(&mut e, &mut ev, t0, 1_000_000, 5, 9000);
        let at: Vec<u64> = outcomes.iter().map(|(s, _)| *s).collect();
        assert_eq!(at, [60, 3660, 7260], "an hour apart, never closer");
        assert!(matches!(outcomes[0].1, Outcome::CapReached { .. }));
        match &outcomes[1].1 {
            Outcome::StillCapped { silent, cap, .. } => {
                assert_eq!(*silent, secs(3660));
                assert_eq!(
                    *cap,
                    Cap {
                        restarts: 0,
                        max: 0
                    }
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(ev.dumps.len(), 1, "no new dump while the stall lasts");
        // The server comes back: one line, then quiet; the next stall starts over.
        e.probes.runtime = true;
        match e.tick(t0 + secs(9005), 1_009_005, &mut ev) {
            Outcome::Recovered { after, silent } => {
                assert_eq!(after, secs(9005 - 60));
                assert_eq!(silent, secs(60));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(e.tick(t0 + secs(9010), 1_009_010, &mut ev), Outcome::Quiet);
        e.probes.runtime = false;
        let again = rounds(&mut e, &mut ev, t0, 1_000_000, 9015, 9200);
        assert!(
            matches!(again[0].1, Outcome::CapReached { .. }),
            "{again:?}"
        );
        assert_eq!(ev.dumps.len(), 2);
    }

    #[test]
    fn the_restarts_file_keeps_the_newest_64() {
        let dir = tempfile::tempdir().unwrap();
        for i in 0..70 {
            record_restart(dir.path(), 1_000 + i);
        }
        let all = read_restarts(dir.path());
        assert_eq!(all.len(), KEEP_RESTARTS);
        assert_eq!(all.first(), Some(&1_006));
        assert_eq!(all.last(), Some(&1_069));
    }

    #[test]
    fn only_five_dumps_are_kept_and_they_are_private() {
        let dir = tempfile::tempdir().unwrap();
        let wd = dir.path().join("watchdog");
        for i in 0..8u64 {
            write_dump(&wd, 1_000_000 + i, "x").unwrap();
        }
        let names = dump_names_newest_first(&wd);
        assert_eq!(names.len(), KEEP_DUMPS);
        assert_eq!(names[0], "dump-000001000007.txt");
        assert_eq!(names[4], "dump-000001000003.txt");
        assert_eq!(dumps(dir.path()).len(), 5);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&wd), 0o750);
            assert_eq!(mode(&wd.join(&names[0])), 0o640);
        }
    }

    #[test]
    fn recent_restart_reports_the_last_one_and_the_count_within_the_window() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            recent_restart(dir.path(), Duration::from_secs(86_400)),
            None
        );
        let wd = dir.path().join("watchdog");
        let now = unix_now();
        record_restart(&wd, now - 200_000);
        record_restart(&wd, now - 7200);
        record_restart(&wd, now - 60);
        assert_eq!(
            recent_restart(dir.path(), Duration::from_secs(86_400)),
            Some((now - 60, 2))
        );
    }

    #[test]
    fn parse_stat_survives_a_name_with_spaces_and_parentheses() {
        let line = "1234 (tokio (rt) worker) S 1 2 3 4 5 6 7 8 9 10 111 222 15 16 17";
        assert_eq!(parse_stat(line), Some(('S', 111, 222)));
        assert_eq!(parse_stat("1 (x) S 1"), None);
        assert_eq!(parse_stat("no parenthesis"), None);
    }

    #[test]
    fn the_report_has_every_section_and_the_cap_headline() {
        let r = Report {
            capped: false,
            time: "2026-01-01T00:00:00Z".into(),
            reason: vec!["runtime: stuck".into()],
            build: "1.0".into(),
            uptime_secs: 7,
            process: vec!["Threads: 3".into()],
            threads: vec![ThreadRow {
                tid: 1,
                name: "main".into(),
                state: 'S',
                wchan: "futex".into(),
                syscall: "202".into(),
                utime: 1,
                stime: 2,
            }],
            stacks: "not captured".into(),
            log: vec!["a log line".into()],
        };
        let text = render_report(&r);
        for part in [
            "Netronym watchdog dump\n",
            "time: 2026-01-01T00:00:00Z",
            "== why\nruntime: stuck",
            "== process\nThreads: 3",
            "== threads (1)",
            "1 main S futex 202 1 2",
            "== stacks\nnot captured",
            "== log, last 1 lines\na log line",
        ] {
            assert!(text.contains(part), "{part} missing from\n{text}");
        }
        let capped = render_report(&Report { capped: true, ..r });
        assert_eq!(
            capped.lines().next(),
            Some("Netronym watchdog dump: restart cap reached; not restarting")
        );
    }

    #[test]
    fn the_live_dump_has_the_thread_table_and_runtime_numbers() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let dir = tempfile::tempdir().unwrap();
        crate::logring::push("a line for the dump");
        let mut w = Writer {
            dir: dir.path().join("watchdog"),
            started: Instant::now(),
            runtime: Some(rt.handle().clone()),
        };
        let why = Reason {
            stall: Stall {
                check: Check::Runtime,
                silent: secs(61),
            },
            ages: vec![(Check::Runtime, secs(61))],
            limit: STALL,
            restart: false,
            cap: None,
        };
        let path = w.dump(&why, 1_800_000_000).unwrap();
        let text = fs::read_to_string(path).unwrap();
        assert!(text.contains("runtime workers: 1"), "{text}");
        assert!(text.contains("== threads"), "{text}");
        assert!(text.contains("a line for the dump"), "{text}");
        assert!(text.contains("gdb -p"), "{text}");
        assert!(
            text.contains("the runtime did not run a task for 61 s (limit 60 s)"),
            "{text}"
        );
    }

    #[test]
    fn the_runtime_check_fails_while_every_worker_is_blocked() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .build()
            .unwrap();
        let control = Arc::new(Control {
            stop: AtomicBool::new(false),
            runtime: Mutex::new(None),
            udp: Mutex::new(None),
        });
        let mut live = Live {
            handle: rt.handle().clone(),
            control,
        };
        assert!(live.runtime(Duration::from_secs(2)));
        assert_eq!(live.listener(Duration::from_millis(50)), None);
        let (release, held) = std::sync::mpsc::channel::<()>();
        rt.spawn(async move {
            let _ = held.recv();
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(!live.runtime(Duration::from_millis(200)));
        release.send(()).unwrap();
        assert!(live.runtime(Duration::from_secs(2)));
    }

    #[test]
    fn metrics_text() {
        let s = Shared::new();
        let mut out = String::new();
        render_from(&s, &mut out);
        assert_eq!(
            out.lines()
                .filter(|l| !l.starts_with('#'))
                .collect::<Vec<_>>(),
            ["netronym_watchdog_enabled 0"]
        );
        s.enabled.store(true, Ordering::Relaxed);
        s.ages[0].store(12, Ordering::Relaxed);
        s.cap_reached.store(2, Ordering::Relaxed);
        s.last_action.store(99, Ordering::Relaxed);
        let mut out = String::new();
        render_from(&s, &mut out);
        for line in [
            "netronym_watchdog_enabled 1",
            "netronym_watchdog_check_age_seconds{check=\"runtime\"} 12",
            "netronym_watchdog_last_action_timestamp_seconds 99",
            "netronym_watchdog_restart_cap_reached_total 2",
        ] {
            assert!(out.lines().any(|l| l == line), "{line} missing from\n{out}");
        }
        assert!(!out.contains("check=\"listener\""));
    }

    #[test]
    fn configuration_ranges_and_defaults() {
        let c: WatchdogConfig = toml::from_str("").unwrap();
        assert_eq!(c, WatchdogConfig::default());
        assert!(c.validate().is_ok());
        let c: WatchdogConfig = toml::from_str("action = \"log\"\nstall_secs = 10").unwrap();
        assert_eq!(c.action, WatchdogAction::Log);
        assert!(toml::from_str::<WatchdogConfig>("action = \"dump\"").is_err());
        assert!(toml::from_str::<WatchdogConfig>("nope = 1").is_err());
        for (c, msg) in [
            (
                WatchdogConfig {
                    stall_secs: 5,
                    ..Default::default()
                },
                "[watchdog] stall_secs must be 10 to 3600",
            ),
            (
                WatchdogConfig {
                    stall_secs: 3601,
                    ..Default::default()
                },
                "stall_secs must be 10 to 3600",
            ),
            (
                WatchdogConfig {
                    max_restarts_per_hour: 101,
                    ..Default::default()
                },
                "max_restarts_per_hour must be 0 to 100",
            ),
        ] {
            assert!(c.validate().unwrap_err().contains(msg));
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn a_huge_wedge_time_is_a_long_wedge_not_a_panic() {
        let now = Instant::now();
        assert!(wedge_deadline(now, 10) > now);
        assert!(wedge_deadline(now, u64::MAX) > now + secs(3600));
    }
}
