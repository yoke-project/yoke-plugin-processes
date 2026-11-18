//! The processes Plugin: the host's processes, as questions, two commands, a stream and two occurrences.
//!
//! - **The table is read at an interval** the application sets, and every reading is counted, whether or not
//!   anyone watches: its `sequence` is the count of readings since the unit started. CPU figures are
//!   measured between two readings, so the first one, having nothing to compare, states a window of zero.
//! - **`processes.top` is a question and a stream of the same record**: the system's summary and the
//!   busiest processes by CPU and by memory, emitted at each reading only while the stream flows. An
//!   interface that attaches late subscribes, then asks, and drops what the stream brings at or below the
//!   sequence it was answered with.
//! - **Reading is never limited, and always bounded**: `processes.list` comes by pages, the top by a count.
//!   A process's environment is never read. Its command line, which may hold a secret, is carried only
//!   where the application says `--command-lines`.
//! - **Acting is guarded.** A command names a process by its pid and, where it can, by its start; the
//!   application decides which processes commands may touch with `--allow <pattern>` and `--protect
//!   <pattern>` on their names. PID 1, the kernel's threads, the Core with what started it and every one
//!   of its units, every other Core on the host with its units, and any program named `yoke*`, are always
//!   protected: the Plugin never signals what runs Yoke. The kernel's permissions still decide the rest.
//! - **Every occurrence carries its facts as JSON in its detail**, which is what an interface client
//!   receives; the line is for the log.

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use yoke_sdk::plugin::{Capability, Command, Declaration, Event, Object, Outcome, Question, Severity, Stream, Unit};

use crate::backend::{
    Process, ProcError, ProcessBackend, System, Table, CAP_KILL, CAP_SYS_NICE, CAP_SYS_PTRACE, SIGNALS,
};

pub const PLUGIN: &str = "com.yoke.processes";
/// The format every answer, frame and detail states as `schema`.
pub const SCHEMA: u32 = 1;

pub const LIST: &str = "processes.list";
pub const TOP: &str = "processes.top";
pub const DETAILS: &str = "processes.details";
pub const PERMISSIONS: &str = "processes.permissions";
pub const QUERIES: [&str; 4] = [LIST, TOP, DETAILS, PERMISSIONS];

pub const SIGNAL: &str = "processes.signal";
pub const RENICE: &str = "processes.renice";
pub const COMMANDS: [&str; 2] = [SIGNAL, RENICE];

pub const STREAMS: [&str; 1] = [TOP];

pub const CPU_HOG: &str = "processes.cpu.hog";
pub const MEMORY_HOG: &str = "processes.memory.hog";
pub const OCCURRENCES: [&str; 2] = [CPU_HOG, MEMORY_HOG];

/// A page of `processes.list` when the payload names none, and the largest.
pub const DEFAULT_LIMIT: usize = 100;
pub const MAX_LIMIT: usize = 500;
/// The most processes the top carries in each of its lists.
pub const MAX_TOP: usize = 100;
/// No answer is larger than this; a page that would be is cut, and says so.
pub const MAX_ANSWER: usize = 1024 * 1024 - 4096;
/// How far a figure must come back under its threshold before its alarm is armed again, in points.
pub const HYSTERESIS: f64 = 5.0;
/// The longest a command waits: a signal or a renice is one system call.
pub const COMMAND_WAIT: Duration = Duration::from_secs(10);
/// The name pattern protected whatever the application says: the Core, its guardian, the tools.
pub const ALWAYS_PROTECTED: &str = "yoke*";

pub fn declaration() -> Declaration {
    let answer = |q: &&str| Capability { name: format!("query.{q}.answer"), governs: Object::Query(q.to_string()) };
    let accept = |c: &&str| Capability { name: format!("command.{c}.accept"), governs: Object::Command(c.to_string()) };
    let publish = |s: &&str| Capability { name: format!("stream.{s}.publish"), governs: Object::Stream(s.to_string()) };
    let report = |o: &&str| Capability { name: format!("event.{o}.report"), governs: Object::Occurrence(o.to_string()) };
    Declaration {
        id: PLUGIN.into(),
        queries: QUERIES.iter().map(|q| q.to_string()).collect(),
        commands: COMMANDS.iter().map(|c| c.to_string()).collect(),
        // Each reading is the whole picture, so a lost one is made good by the next.
        streams: vec![Stream { id: TOP.into(), tolerates_loss: true, tolerates_reorder: false, max_frame: 0 }],
        occurrences: OCCURRENCES.iter().map(|o| o.to_string()).collect(),
        capabilities: QUERIES
            .iter()
            .map(answer)
            .chain(COMMANDS.iter().map(accept))
            .chain(STREAMS.iter().map(publish))
            .chain(OCCURRENCES.iter().map(report))
            .collect(),
        ..Default::default()
    }
}

/// What the application sets among the unit's arguments.
#[derive(Debug, Clone)]
pub struct Config {
    /// How often the table is read.
    pub interval_ms: u64,
    /// How many processes the top carries in each list.
    pub top: usize,
    /// `processes.cpu.hog` when one process holds this share of one core...
    pub hog_cpu_percent: f64,
    /// ...`processes.memory.hog` when its resident memory is this share of the host's...
    pub hog_memory_percent: f64,
    /// ...for this long.
    pub for_seconds: u64,
    /// Whether command lines are carried at all.
    pub command_lines: bool,
    pub policy: Policy,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            interval_ms: 2000,
            top: 10,
            hog_cpu_percent: 90.0,
            hog_memory_percent: 25.0,
            for_seconds: 30,
            command_lines: false,
            policy: Policy::default(),
        }
    }
}

impl Config {
    /// `--interval-ms N`, `--top N`, `--hog-cpu-percent P`, `--hog-memory-percent P`, `--for-seconds N`,
    /// `--command-lines`, and `--allow <pattern>` and `--protect <pattern>` as many times as needed.
    /// Anything else is passed over, and a value that does not read leaves the default.
    pub fn from_args(args: impl IntoIterator<Item = String>) -> Self {
        let mut c = Config::default();
        let mut args = args.into_iter();
        while let Some(a) = args.next() {
            match a.as_str() {
                "--command-lines" => c.command_lines = true,
                "--allow" => c.policy.allow.extend(args.next()),
                "--protect" => c.policy.protect.extend(args.next()),
                "--interval-ms" => {
                    c.interval_ms = args.next().and_then(|v| v.parse().ok()).filter(|n| *n >= 100).unwrap_or(c.interval_ms)
                }
                "--top" => {
                    c.top = args.next().and_then(|v| v.parse().ok()).filter(|n| (1..=MAX_TOP).contains(n)).unwrap_or(c.top)
                }
                "--hog-cpu-percent" => c.hog_cpu_percent = args.next().and_then(|v| v.parse().ok()).unwrap_or(c.hog_cpu_percent),
                "--hog-memory-percent" => {
                    c.hog_memory_percent = args.next().and_then(|v| v.parse().ok()).unwrap_or(c.hog_memory_percent)
                }
                "--for-seconds" => c.for_seconds = args.next().and_then(|v| v.parse().ok()).unwrap_or(c.for_seconds),
                _ => {}
            }
        }
        c
    }

    /// How many readings in a row make the duration.
    fn readings(&self) -> u32 {
        (self.for_seconds * 1000).div_ceil(self.interval_ms).max(1) as u32
    }
}

/// Which processes a command may act on, by their names: `*` matches any run of characters.
#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub allow: Vec<String>,
    pub protect: Vec<String>,
}

/// Whether name matches pattern, `*` standing for any run of characters.
pub fn matches(pattern: &str, name: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == name;
    }
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if !name.starts_with(first) || !name.ends_with(last) || name.len() < first.len() + last.len() {
        return false;
    }
    let mut rest = &name[first.len()..name.len() - last.len()];
    for part in &parts[1..parts.len() - 1] {
        match rest.find(part) {
            Some(i) => rest = &rest[i + part.len()..],
            None => return false,
        }
    }
    true
}

/// The processes that run Yoke, as a table shows them: this unit and every process above it up to PID 1
/// — the Core among them, and what started the Core — and every process under the Core, which is every
/// unit of the instance with what each started. The Core is the nearest process above named `yoke-core`,
/// or this unit's parent where none is. Every other process named `yoke-core` on the host is a Core too,
/// and what is under it is protected as well: a unit's own name says nothing, since a Core starts its
/// units through a descriptor.
pub fn runs_yoke(table: &Table, me: i32, parent: i32) -> BTreeSet<i32> {
    let ppid: HashMap<i32, i32> = table.processes.iter().map(|p| (p.pid, p.ppid)).collect();
    let name: HashMap<i32, &str> = table.processes.iter().map(|p| (p.pid, p.name.as_str())).collect();
    let mut out = BTreeSet::from([me]);
    let mut core = None;
    let mut at = parent;
    while at > 0 && out.insert(at) {
        if core.is_none() && name.get(&at) == Some(&"yoke-core") {
            core = Some(at);
        }
        at = ppid.get(&at).copied().unwrap_or(0);
    }
    let core = core.unwrap_or(parent);
    let mut children: HashMap<i32, Vec<i32>> = HashMap::new();
    for p in &table.processes {
        children.entry(p.ppid).or_default().push(p.pid);
    }
    // Under PID 1 is everything: only a Core is a root whose descendants are protected.
    let mut todo: Vec<i32> = table.processes.iter().filter(|p| p.name == "yoke-core").map(|p| p.pid).collect();
    todo.push(core);
    todo.retain(|&c| c > 1);
    out.extend(todo.iter().copied());
    while let Some(pid) = todo.pop() {
        for &c in children.get(&pid).map(Vec::as_slice).unwrap_or(&[]) {
            if out.insert(c) {
                todo.push(c);
            }
        }
    }
    out
}

impl Policy {
    /// Why the process may not be acted on, or nothing.
    pub fn refuses(&self, p: &Process, yoke: &BTreeSet<i32>) -> Option<Error> {
        let who = format!("{} ({})", p.name, p.pid);
        if p.pid <= 1 {
            return Some(Error::Protected(format!("pid {} is the host's init, and is never acted on", p.pid)));
        }
        if p.kernel_thread {
            return Some(Error::Protected(format!("{who} is a thread of the kernel, and is never acted on")));
        }
        if yoke.contains(&p.pid) {
            return Some(Error::Protected(format!(
                "{who} runs Yoke — the Core, what started it, or one of its units — and is never acted on"
            )));
        }
        if matches(ALWAYS_PROTECTED, &p.name) {
            return Some(Error::Protected(format!("{who} is a program of Yoke, and is never acted on")));
        }
        if self.protect.iter().any(|pat| matches(pat, &p.name)) {
            return Some(Error::Protected(format!("{who} is protected by the application")));
        }
        if !self.allow.is_empty() && !self.allow.iter().any(|pat| matches(pat, &p.name)) {
            return Some(Error::NotAllowed(format!("{who} is not among the processes the application allows")));
        }
        None
    }
}

#[derive(Debug)]
pub enum Error {
    Invalid(String),
    Protected(String),
    NotAllowed(String),
    Proc(ProcError),
}

impl From<ProcError> for Error {
    fn from(e: ProcError) -> Self {
        Error::Proc(e)
    }
}

pub fn code(e: &Error) -> &'static str {
    match e {
        Error::Invalid(_) | Error::Proc(ProcError::Invalid(_)) => "invalid",
        Error::Protected(_) => "protected",
        Error::NotAllowed(_) => "not_allowed",
        Error::Proc(ProcError::Unavailable(_)) => "unavailable",
        Error::Proc(ProcError::NotFound(_)) => "not_found",
        Error::Proc(ProcError::PermissionDenied(_)) => "permission_denied",
        Error::Proc(ProcError::Os(_)) => "backend",
    }
}

pub fn message(e: &Error) -> String {
    match e {
        Error::Invalid(m) | Error::Protected(m) | Error::NotAllowed(m) => m.clone(),
        Error::Proc(e) => e.to_string(),
    }
}

fn input<T: DeserializeOwned>(what: &str, payload: &[u8]) -> Result<T, Error> {
    let payload = if payload.iter().all(u8::is_ascii_whitespace) { b"{}".as_slice() } else { payload };
    serde_json::from_slice(payload).map_err(|e| {
        let kind = match e.classify() {
            serde_json::error::Category::Data => "a field is missing, unknown or of the wrong type",
            _ => "it is not JSON",
        };
        Error::Invalid(format!("the payload is not what {what} takes: {kind}, at line {} column {}", e.line(), e.column()))
    })
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NoInput {}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ListInput {
    pub offset: usize,
    pub limit: Option<usize>,
    /// `pid` (the default), `cpu`, `memory` or `name`.
    pub sort: Option<String>,
    /// Only this account's processes, by name.
    pub user: Option<String>,
    /// Only the processes whose name matches this pattern.
    pub name: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PidInput {
    pub pid: i32,
    /// The start a reading stated: where given, a pid that now names another process is not found.
    #[serde(default)]
    pub start: Option<u64>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignalInput {
    pub pid: i32,
    #[serde(default)]
    pub start: Option<u64>,
    /// `TERM`, `KILL`, `STOP`, `CONT`, `HUP`, `INT`, `USR1` or `USR2`, in any case, `SIG` allowed before.
    pub signal: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReniceInput {
    pub pid: i32,
    #[serde(default)]
    pub start: Option<u64>,
    /// From -20, the most favoured, to 19; lowering it takes a privilege.
    pub nice: i32,
}

/// The number of a signal the commands send, by any of its names.
pub fn signal_of(name: &str) -> Option<(&'static str, i32)> {
    let upper = name.to_ascii_uppercase();
    let bare = upper.strip_prefix("SIG").unwrap_or(&upper);
    SIGNALS.iter().find(|(n, _)| *n == bare).copied()
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

/// What the Plugin does on its Session, so a test can stand in for the Unit.
pub trait Acts {
    fn answer(&self, q: &Question, payload: Vec<u8>) -> impl std::future::Future<Output = Result<(), yoke_sdk::base::Error>>;
    fn fail(&self, q: &Question, code: &str, message: &str) -> impl std::future::Future<Output = Result<(), yoke_sdk::base::Error>>;
    fn ack(&self, c: &Command, outcome: Outcome, line: &str) -> impl std::future::Future<Output = Result<(), yoke_sdk::base::Error>>;
    /// An occurrence, its facts as JSON in its detail.
    fn report(&self, occurrence: &str, severity: u8, line: &str, detail: Value) -> impl std::future::Future<Output = Result<(), yoke_sdk::base::Error>>;
    fn emit(&self, stream: &str, payload: Vec<u8>) -> impl std::future::Future<Output = Result<(), yoke_sdk::base::Error>>;
}

impl Acts for Unit {
    async fn answer(&self, q: &Question, payload: Vec<u8>) -> Result<(), yoke_sdk::base::Error> {
        Unit::answer(self, q, payload).await
    }
    async fn fail(&self, q: &Question, code: &str, message: &str) -> Result<(), yoke_sdk::base::Error> {
        Unit::fail(self, &q.id, code, message).await
    }
    async fn ack(&self, c: &Command, outcome: Outcome, line: &str) -> Result<(), yoke_sdk::base::Error> {
        Unit::ack(self, c, outcome, line).await
    }
    async fn report(&self, occurrence: &str, severity: u8, line: &str, detail: Value) -> Result<(), yoke_sdk::base::Error> {
        Unit::report(self, occurrence, Some(Severity::of(severity)), line, detail.to_string().into_bytes()).await
    }
    async fn emit(&self, stream: &str, payload: Vec<u8>) -> Result<(), yoke_sdk::base::Error> {
        Unit::emit(self, stream, payload).await
    }
}

/// One process in one reading, with the share of a core it used since the reading before.
#[derive(Debug, Clone)]
struct Row {
    p: Process,
    cpu_percent: f64,
}

/// One reading, counted.
struct Reading {
    sequence: u64,
    at_ms: u64,
    window_ms: u64,
    system: System,
    cpu_percent: f64,
    rows: Vec<Row>,
}

/// A process in a reading, as every answer and frame carries it.
fn entry(r: &Row, system: &System, command_lines: bool) -> Value {
    let p = &r.p;
    let mut v = json!({
        "pid": p.pid, "ppid": p.ppid, "start": p.start, "name": p.name, "user": p.user, "uid": p.uid,
        "state": p.state.to_string(), "threads": p.threads, "nice": p.nice, "priority": p.priority,
        "started_at": system.boot_time + p.start / system.clock_ticks.max(1),
        "cpu_percent": round1(r.cpu_percent),
        "cpu_time_s": round1(p.cpu_ticks as f64 / system.clock_ticks.max(1) as f64),
        "rss_bytes": p.rss_bytes, "virt_bytes": p.virt_bytes, "kernel_thread": p.kernel_thread,
    });
    if command_lines {
        v["command_line"] = json!(p.command_line);
    }
    v
}

impl Reading {
    fn summary(&self) -> Value {
        let s = &self.system;
        let (mut running, mut sleeping, mut stopped, mut zombie, mut threads) = (0, 0, 0, 0, 0u64);
        for r in &self.rows {
            threads += r.p.threads as u64;
            match r.p.state {
                'R' => running += 1,
                'T' | 't' => stopped += 1,
                'Z' | 'X' => zombie += 1,
                _ => sleeping += 1,
            }
        }
        json!({
            "cpu_percent": round1(self.cpu_percent), "ncpu": s.ncpu, "load": s.load, "uptime_s": s.uptime_s.round(),
            "memory": { "total_bytes": s.mem_total, "available_bytes": s.mem_available },
            "swap": { "total_bytes": s.swap_total, "free_bytes": s.swap_free },
            "tasks": { "total": self.rows.len(), "running": running, "sleeping": sleeping, "stopped": stopped, "zombie": zombie },
            "threads": threads,
        })
    }

    fn stamp(&self) -> Value {
        json!({ "schema": SCHEMA, "sequence": self.sequence, "at_ms": self.at_ms, "window_ms": self.window_ms })
    }

    fn sorted(&self, by: &str) -> Vec<&Row> {
        let mut v: Vec<&Row> = self.rows.iter().collect();
        match by {
            "cpu" => v.sort_by(|a, b| b.cpu_percent.total_cmp(&a.cpu_percent).then(b.p.rss_bytes.cmp(&a.p.rss_bytes))),
            "memory" => v.sort_by(|a, b| b.p.rss_bytes.cmp(&a.p.rss_bytes)),
            "name" => v.sort_by(|a, b| a.p.name.cmp(&b.p.name).then(a.p.pid.cmp(&b.p.pid))),
            _ => {}
        }
        v
    }

    /// The record `processes.top` answers and emits: no command line, so that it stays small.
    fn top(&self, n: usize) -> Value {
        let list = |by| self.sorted(by).into_iter().take(n).map(|r| entry(r, &self.system, false)).collect::<Vec<_>>();
        let mut v = self.stamp();
        v["summary"] = self.summary();
        v["by_cpu"] = json!(list("cpu"));
        v["by_memory"] = json!(list("memory"));
        v
    }
}

/// An alarm: reported once its condition has held for the readings it needs, and armed again only once
/// the figure has come back under its threshold by the hysteresis.
#[derive(Debug, Default)]
struct Alarm {
    held: u32,
    reported: bool,
}

impl Alarm {
    fn step(&mut self, holds: bool, cleared: bool, needed: u32) -> bool {
        if cleared {
            *self = Alarm::default();
            return false;
        }
        if !holds {
            self.held = 0;
            return false;
        }
        self.held += 1;
        if self.held >= needed && !self.reported {
            self.reported = true;
            return true;
        }
        false
    }
}

#[derive(Default)]
struct State {
    sequence: u64,
    last: Option<Reading>,
    /// Each process's CPU ticks at the reading before, by (pid, start).
    prev: HashMap<(i32, u64), u64>,
    prev_cpu: Option<(u64, u64)>,
    cpu_alarms: HashMap<(i32, u64), Alarm>,
    memory_alarms: HashMap<(i32, u64), Alarm>,
    failing: Option<String>,
}

pub type Backend = Result<Arc<dyn ProcessBackend>, ProcError>;

pub struct Processes {
    pub backend: Backend,
    pub config: Config,
    state: Mutex<State>,
    flows: AtomicBool,
}

impl Processes {
    pub fn new(backend: Backend, config: Config) -> Arc<Processes> {
        Arc::new(Processes { backend, config, state: Mutex::new(State::default()), flows: AtomicBool::new(false) })
    }

    fn host(&self) -> Result<Arc<dyn ProcessBackend>, Error> {
        match &self.backend {
            Ok(b) => Ok(b.clone()),
            Err(e) => Err(Error::Proc(ProcError::Unavailable(e.to_string()))),
        }
    }

    /// Runs a call of the backend away from the Session's tasks: each blocks on /proc.
    async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(&dyn ProcessBackend) -> Result<T, ProcError> + Send + 'static,
    ) -> Result<T, Error> {
        let b = self.host()?;
        tokio::task::spawn_blocking(move || f(b.as_ref()))
            .await
            .map_err(|e| Error::Proc(ProcError::Os(e.to_string())))?
            .map_err(Error::Proc)
    }

    /// One reading of the table, as the periodic reading makes it.
    pub async fn read(&self) -> Result<Table, Error> {
        let lines = self.config.command_lines;
        self.blocking(move |b| b.read(lines)).await
    }

    /// What the health should say after a reading that went as given, where it changes.
    pub fn health(&self, read: &Result<Table, Error>) -> Option<(u8, String)> {
        let mut s = self.state.lock().unwrap();
        match read {
            Ok(t) => {
                let was = s.failing.take();
                (was.is_some() || s.sequence == 0).then(|| {
                    (0, format!("{} process(es) on {} CPU(s), read from /proc", t.processes.len(), t.system.ncpu))
                })
            }
            Err(e) => {
                let line = format!("the process table cannot be read: {}", message(e));
                (s.failing.as_ref() != Some(&line)).then(|| {
                    s.failing = Some(line.clone());
                    (50, line)
                })
            }
        }
    }

    /// One reading: counted, measured against the one before, kept for the questions, emitted where the
    /// stream flows, and the alarms it makes reported.
    pub async fn tick(&self, u: &impl Acts, table: Table) -> Result<(), yoke_sdk::base::Error> {
        let needed = self.config.readings();
        let (record, reports) = {
            let mut s = self.state.lock().unwrap();
            let sys = table.system.clone();
            let (dtotal, didle) = match s.prev_cpu {
                Some((t, i)) => (sys.cpu_total.saturating_sub(t), sys.cpu_idle.saturating_sub(i)),
                None => (0, 0),
            };
            let mut prev = HashMap::with_capacity(table.processes.len());
            let rows: Vec<Row> = table
                .processes
                .into_iter()
                .map(|p| {
                    let key = (p.pid, p.start);
                    let cpu_percent = match s.prev.get(&key) {
                        Some(&before) if dtotal > 0 => {
                            p.cpu_ticks.saturating_sub(before) as f64 / dtotal as f64 * sys.ncpu as f64 * 100.0
                        }
                        _ => 0.0,
                    };
                    prev.insert(key, p.cpu_ticks);
                    Row { p, cpu_percent }
                })
                .collect();
            s.prev = prev;
            s.prev_cpu = Some((sys.cpu_total, sys.cpu_idle));
            s.sequence += 1;
            let cpu_percent = if dtotal > 0 { (100.0 * (1.0 - didle as f64 / dtotal as f64)).clamp(0.0, 100.0) } else { 0.0 };
            let window_ms = dtotal * 1000 / (sys.ncpu.max(1) as u64 * sys.clock_ticks.max(1));
            let reading = Reading { sequence: s.sequence, at_ms: now_ms(), window_ms, system: sys, cpu_percent, rows };

            // The alarms, one per process; a process gone takes its alarm with it.
            let mut reports = Vec::new();
            let measured = dtotal > 0;
            let total = reading.system.mem_total.max(1) as f64;
            let (hog_cpu, hog_mem) = (self.config.hog_cpu_percent, self.config.hog_memory_percent);
            let live: std::collections::HashSet<(i32, u64)> = reading.rows.iter().map(|r| (r.p.pid, r.p.start)).collect();
            s.cpu_alarms.retain(|k, _| live.contains(k));
            s.memory_alarms.retain(|k, _| live.contains(k));
            for r in &reading.rows {
                let key = (r.p.pid, r.p.start);
                if measured {
                    let cpu = r.cpu_percent;
                    let alarm = s.cpu_alarms.entry(key).or_default();
                    if alarm.step(cpu >= hog_cpu, cpu < hog_cpu - HYSTERESIS, needed) {
                        let line = format!(
                            "{} ({}) at {:.0} % of a core for {} s",
                            r.p.name, r.p.pid, cpu, self.config.for_seconds
                        );
                        let mut detail = entry(r, &reading.system, false);
                        detail["schema"] = json!(SCHEMA);
                        detail["line"] = json!(line);
                        reports.push((CPU_HOG, 30u8, line, detail));
                    }
                }
                let share = 100.0 * r.p.rss_bytes as f64 / total;
                let alarm = s.memory_alarms.entry(key).or_default();
                if alarm.step(share >= hog_mem, share < hog_mem - HYSTERESIS, needed) {
                    let line = format!(
                        "{} ({}) holds {:.0} % of the memory for {} s",
                        r.p.name, r.p.pid, share, self.config.for_seconds
                    );
                    let mut detail = entry(r, &reading.system, false);
                    detail["schema"] = json!(SCHEMA);
                    detail["line"] = json!(line);
                    detail["memory_percent"] = json!(round1(share));
                    reports.push((MEMORY_HOG, 50u8, line, detail));
                }
            }
            let record = self.flows.load(Ordering::Relaxed).then(|| reading.top(self.config.top));
            s.last = Some(reading);
            (record, reports)
        };
        let mut first = Ok(());
        if let Some(record) = record {
            first = u.emit(TOP, record.to_string().into_bytes()).await;
        }
        for (occurrence, severity, line, detail) in reports {
            first = first.and(u.report(occurrence, severity, &line, detail).await);
        }
        first
    }

    /// The stream was activated: it is given the latest reading at once.
    pub async fn activated(&self, u: &impl Acts, stream: &str) -> Result<(), yoke_sdk::base::Error> {
        if stream != TOP {
            return Ok(());
        }
        self.flows.store(true, Ordering::Relaxed);
        let record = self.state.lock().unwrap().last.as_ref().map(|r| r.top(self.config.top));
        match record {
            Some(record) => u.emit(TOP, record.to_string().into_bytes()).await,
            None => Ok(()),
        }
    }

    pub fn stopped(&self, stream: &str) {
        if stream == TOP {
            self.flows.store(false, Ordering::Relaxed);
        }
    }

    /// A fresh table, the processes that run Yoke in it, and the process a payload names.
    async fn target(&self, pid: i32, start: Option<u64>) -> Result<(Process, BTreeSet<i32>, Table), Error> {
        let (table, (me, parent)) = self.blocking(|b| Ok((b.read(false)?, b.me()))).await?;
        let yoke = runs_yoke(&table, me, parent);
        let p = table
            .processes
            .iter()
            .find(|p| p.pid == pid)
            .cloned()
            .ok_or_else(|| ProcError::NotFound(format!("there is no process {pid}")))?;
        if start.is_some_and(|s| s != p.start) {
            return Err(ProcError::NotFound(format!("pid {pid} is now another process")).into());
        }
        Ok((p, yoke, table))
    }

    pub async fn answer(&self, query: &str, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let v = match query {
            TOP => {
                let _: NoInput = input(query, payload)?;
                self.host()?;
                let s = self.state.lock().unwrap();
                let r = s.last.as_ref().ok_or_else(|| ProcError::Unavailable("the table has not been read yet".into()))?;
                r.top(self.config.top)
            }
            LIST => {
                let i: ListInput = input(query, payload)?;
                let limit = i.limit.unwrap_or(DEFAULT_LIMIT);
                if !(1..=MAX_LIMIT).contains(&limit) {
                    return Err(Error::Invalid(format!("limit runs from 1 to {MAX_LIMIT}, and {limit} is not in it")));
                }
                let sort = i.sort.as_deref().unwrap_or("pid");
                if !["pid", "cpu", "memory", "name"].contains(&sort) {
                    return Err(Error::Invalid(format!("sort is pid, cpu, memory or name, and {sort} is none of them")));
                }
                self.host()?;
                let s = self.state.lock().unwrap();
                let r = s.last.as_ref().ok_or_else(|| ProcError::Unavailable("the table has not been read yet".into()))?;
                let matched: Vec<&Row> = r
                    .sorted(sort)
                    .into_iter()
                    .filter(|row| i.user.as_ref().is_none_or(|u| *u == row.p.user))
                    .filter(|row| i.name.as_ref().is_none_or(|n| matches(n, &row.p.name)))
                    .collect();
                let mut used = 512;
                let mut page = Vec::new();
                let mut cut = false;
                for row in matched.iter().skip(i.offset).take(limit) {
                    let e = entry(row, &r.system, self.config.command_lines);
                    used += e.to_string().len() + 1;
                    if used > MAX_ANSWER {
                        cut = true;
                        break;
                    }
                    page.push(e);
                }
                let mut v = r.stamp();
                v["total"] = json!(r.rows.len());
                v["matched"] = json!(matched.len());
                v["offset"] = json!(i.offset);
                v["cut"] = json!(cut);
                v["command_lines"] = json!(self.config.command_lines);
                v["processes"] = json!(page);
                v
            }
            DETAILS => {
                let i: PidInput = input(query, payload)?;
                let (p, yoke, table) = self.target(i.pid, i.start).await?;
                let (pid, lines) = (p.pid, self.config.command_lines);
                let d = self.blocking(move |b| b.details(pid, lines)).await?;
                let cpu = {
                    let s = self.state.lock().unwrap();
                    s.last.as_ref().and_then(|r| r.rows.iter().find(|r| r.p.pid == p.pid && r.p.start == p.start).map(|r| r.cpu_percent))
                };
                let row = Row { p: Process { command_line: d.command_line.clone(), ..p.clone() }, cpu_percent: cpu.unwrap_or(0.0) };
                let mut v = entry(&row, &table.system, lines);
                v["schema"] = json!(SCHEMA);
                v["command_lines"] = json!(lines);
                if cpu.is_none() {
                    v["cpu_percent"] = Value::Null;
                }
                v["executable"] = json!(d.executable);
                v["working_directory"] = json!(d.working_directory);
                v["open_files"] = json!(d.open_files);
                v["cgroup"] = json!(d.cgroup);
                v["owner"] = json!(d.owner);
                v["io_read_bytes"] = json!(d.io_read_bytes);
                v["io_write_bytes"] = json!(d.io_write_bytes);
                v["guard"] = match self.config.policy.refuses(&p, &yoke) {
                    None => json!({ "acts": true }),
                    Some(e) => json!({ "acts": false, "code": code(&e), "reason": message(&e) }),
                };
                v
            }
            PERMISSIONS => {
                let _: NoInput = input(query, payload)?;
                let (table, (me, parent), account) = self.blocking(|b| Ok((b.read(false)?, b.me(), b.account()))).await?;
                let yoke = runs_yoke(&table, me, parent);
                let root = account.euid == 0;
                let has = |bit: u32| root || account.capabilities.is_some_and(|c| c & (1u64 << bit) != 0);
                let caps = match account.capabilities {
                    Some(c) => format!("uid {}, effective capabilities {c:016x}", account.euid),
                    None => format!("uid {}, effective capabilities unreadable", account.euid),
                };
                let may = |action: &str, yes: bool, detail: String| json!({ "action": action, "result": if yes { "yes" } else { "no" }, "detail": detail });
                json!({
                    "schema": SCHEMA,
                    "account": { "uid": account.euid, "user": account.user },
                    "capabilities": { "kill": has(CAP_KILL), "sys_nice": has(CAP_SYS_NICE), "sys_ptrace": has(CAP_SYS_PTRACE) },
                    "may": [
                        may("signal the account's own processes", true, "the kernel allows it to the same uid".into()),
                        may("signal other accounts' processes", has(CAP_KILL), format!("takes uid 0 or CAP_KILL; {caps}")),
                        may("raise the nice of the account's own processes", true, "the kernel allows it to the same uid".into()),
                        may("lower a nice value, or renice other accounts' processes", has(CAP_SYS_NICE),
                            format!("takes CAP_SYS_NICE, or an RLIMIT_NICE allowance not checked here; {caps}")),
                        may("read other accounts' I/O counters, files and working directories", has(CAP_SYS_PTRACE),
                            format!("takes CAP_SYS_PTRACE; {caps}")),
                    ],
                    "application": { "allow": self.config.policy.allow, "protect": self.config.policy.protect },
                    "always_protected": [
                        "pid 1", "the kernel's threads", "the Core, what started it, and every unit under it",
                        "every other process named yoke-core, and every unit under it",
                        format!("any process named {ALWAYS_PROTECTED}"),
                    ],
                    "runs_yoke": yoke,
                    "command_lines": self.config.command_lines,
                })
            }
            other => return Err(Error::Invalid(format!("{other} is not a question of {PLUGIN}"))),
        };
        Ok(v.to_string().into_bytes())
    }

    pub async fn act(&self, command: &str, payload: &[u8]) -> Result<String, Error> {
        match command {
            SIGNAL => {
                let i: SignalInput = input(command, payload)?;
                let (name, number) = signal_of(&i.signal).ok_or_else(|| {
                    let names: Vec<&str> = SIGNALS.iter().map(|(n, _)| *n).collect();
                    Error::Invalid(format!("{} is not a signal this Plugin sends ({})", i.signal, names.join(", ")))
                })?;
                let (p, yoke, _) = self.target(i.pid, i.start).await?;
                if let Some(e) = self.config.policy.refuses(&p, &yoke) {
                    return Err(e);
                }
                let (pid, start) = (p.pid, p.start);
                self.blocking(move |b| b.signal(pid, start, number)).await?;
                Ok(format!("SIG{name} sent to {} ({pid})", p.name))
            }
            RENICE => {
                let i: ReniceInput = input(command, payload)?;
                if !(-20..=19).contains(&i.nice) {
                    return Err(Error::Invalid(format!("a nice value runs from -20 to 19, and {} is not one", i.nice)));
                }
                let (p, yoke, _) = self.target(i.pid, i.start).await?;
                if let Some(e) = self.config.policy.refuses(&p, &yoke) {
                    return Err(e);
                }
                let (pid, start, nice) = (p.pid, p.start, i.nice);
                self.blocking(move |b| b.renice(pid, start, nice)).await?;
                Ok(format!("the nice of {} ({pid}) is {nice}", p.name))
            }
            other => Err(Error::Invalid(format!("{other} is not a command of {PLUGIN}"))),
        }
    }
}

/// Does what one event of the Session asks: a declared question is answered or failed, a declared
/// command acknowledged, always; anything else is left alone.
pub async fn handle(u: &impl Acts, event: &Event, p: &Processes) -> Result<(), yoke_sdk::base::Error> {
    match event {
        Event::Question(q) if QUERIES.contains(&q.r#type.as_str()) => match p.answer(&q.r#type, &q.payload).await {
            Ok(answer) => u.answer(q, answer).await,
            Err(e) => u.fail(q, code(&e), &message(&e)).await,
        },
        Event::Command(c) if COMMANDS.contains(&c.r#type.as_str()) => {
            match tokio::time::timeout(COMMAND_WAIT, p.act(&c.r#type, &c.payload)).await {
                Ok(Ok(line)) => u.ack(c, Outcome::Done, &line).await,
                Ok(Err(e)) => u.ack(c, Outcome::Failed, &format!("{}: {}", code(&e), message(&e))).await,
                Err(_) => u.ack(c, Outcome::Failed, "backend: the process table did not answer in time").await,
            }
        }
        _ => Ok(()),
    }
}
