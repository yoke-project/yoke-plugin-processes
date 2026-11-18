//! Bridges the window and the processes Plugin, through the interface contract alone.
//!
//! - **Reading.** `processes.top` is a reading at the unit's interval, with a sequence: the panel
//!   subscribes first, starts the stream where it does not flow, then asks it, and drops every frame at
//!   or below the sequence it was answered with. Each reading carries the busiest by CPU and by memory;
//!   the panel shows the one chosen.
//! - **Acting.** A process is selected, and asked with `processes.details`, which says whether a command
//!   may act on it and why not. A signal or a renice names it by its pid and its start, so a pid the
//!   kernel has given to another process in between is refused rather than acted on; the acknowledgement
//!   is the message at the top.
//! - **The events** are the Core's events about the unit: its state, its health, the occurrences it
//!   reports — a process holding a core, or too much of the memory.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use slint::{ComponentHandle, ModelRc, SharedString, VecModel, Weak};
use tokio::runtime::Handle;
use tokio::time::{interval, sleep};
use yoke_proto::interface::v1::subscribed::Carries;
use yoke_sdk::interface::{Attachment, Filter, Options};

use crate::{MainWindow, ProcRow};

const TOP: &str = "processes.top";
const DETAILS: &str = "processes.details";
const MAX_EVENTS: usize = 300;
const EVENTS_REDRAW: Duration = Duration::from_millis(500);
const AGAIN: Duration = Duration::from_secs(2);

#[derive(Default)]
struct Log {
    lines: VecDeque<String>,
    dirty: bool,
}

pub struct Shared {
    unit: String,
    attachment: OnceLock<Arc<Attachment>>,
    started: Mutex<Vec<String>>,
}

/// What the window shows: the latest reading, the list chosen, and the process selected.
#[derive(Default)]
struct View {
    last: Value,
    by_memory: bool,
    selected: Option<(i64, u64)>,
}

#[derive(Clone)]
struct Ctx {
    at: Arc<Attachment>,
    unit: String,
    ui: Weak<MainWindow>,
    log: Arc<Mutex<Log>>,
    view: Arc<Mutex<View>>,
    t0: Instant,
    shared: Arc<Shared>,
}

fn say(ui: &Weak<MainWindow>, msg: impl Into<String>) {
    let m = msg.into();
    let _ = ui.upgrade_in_event_loop(move |u| u.set_message(m.into()));
}

fn bytes(n: u64) -> String {
    let n = n as f64;
    if n >= 1073741824.0 {
        format!("{:.1} GiB", n / 1073741824.0)
    } else if n >= 1048576.0 {
        format!("{:.0} MiB", n / 1048576.0)
    } else {
        format!("{:.0} KiB", n / 1024.0)
    }
}

pub fn start(rt: Handle, address: String, unit: String, ui: &MainWindow) -> Arc<Shared> {
    let shared = Arc::new(Shared { unit: unit.clone(), attachment: OnceLock::new(), started: Mutex::new(Vec::new()) });
    let weak = ui.as_weak();
    let log = Arc::new(Mutex::new(Log::default()));
    let view = Arc::new(Mutex::new(View::default()));
    let ready: Arc<OnceLock<Ctx>> = Arc::new(OnceLock::new());

    {
        let view = view.clone();
        let weak = weak.clone();
        ui.on_sort_changed(move |by_memory| {
            let mut v = view.lock().unwrap();
            v.by_memory = by_memory;
            let rows = rows_of(&v.last, by_memory);
            let _ = weak.upgrade_in_event_loop(move |u| u.set_rows(ModelRc::new(VecModel::from(rows))));
        });
    }
    {
        let (ready, rt, weak) = (ready.clone(), rt.clone(), weak.clone());
        ui.on_select(move |pid, start| match ready.get() {
            Some(c) => {
                let start: u64 = start.parse().unwrap_or(0);
                c.view.lock().unwrap().selected = Some((pid as i64, start));
                let c = c.clone();
                rt.spawn(async move { details(&c, pid as i64, start).await });
            }
            None => say(&weak, "Not attached to the application yet"),
        });
    }
    {
        let (ready, rt, weak) = (ready.clone(), rt.clone(), weak.clone());
        ui.on_signal(move |signal| match ready.get() {
            Some(c) => {
                let Some((pid, start)) = c.view.lock().unwrap().selected else { return };
                let c = c.clone();
                rt.spawn(async move {
                    let payload = json!({ "pid": pid, "start": start, "signal": signal.to_string() });
                    match command(&c, "processes.signal", payload).await {
                        Ok(line) => say(&c.ui, line),
                        Err(e) => say(&c.ui, format!("Not sent: {e}")),
                    }
                    details(&c, pid, start).await;
                });
            }
            None => say(&weak, "Not attached to the application yet"),
        });
    }
    {
        let (ready, rt, weak) = (ready.clone(), rt.clone(), weak.clone());
        ui.on_renice(move |nice| match ready.get() {
            Some(c) => {
                let Some((pid, start)) = c.view.lock().unwrap().selected else { return };
                let c = c.clone();
                rt.spawn(async move {
                    match command(&c, "processes.renice", json!({ "pid": pid, "start": start, "nice": nice })).await {
                        Ok(line) => say(&c.ui, line),
                        Err(e) => say(&c.ui, format!("Not reniced: {e}")),
                    }
                    details(&c, pid, start).await;
                });
            }
            None => say(&weak, "Not attached to the application yet"),
        });
    }
    {
        let (log, weak) = (log.clone(), weak.clone());
        ui.on_clear_events(move || {
            let mut l = log.lock().unwrap();
            l.lines.clear();
            l.dirty = false;
            let _ = weak.upgrade_in_event_loop(|u| u.set_events(ModelRc::new(VecModel::default())));
        });
    }

    let shared2 = shared.clone();
    rt.spawn(async move {
        let at = match Attachment::attach(&address, Options::new()).await {
            Ok(at) => Arc::new(at),
            Err(e) => {
                say(&weak, format!("Cannot attach to {address}: {e}"));
                return;
            }
        };
        let _ = shared2.attachment.set(at.clone());
        let c = Ctx { at, unit, ui: weak, log, view, t0: Instant::now(), shared: shared2 };
        let _ = ready.set(c.clone());
        say(&c.ui, "Attached");
        tokio::spawn(redraw_events(c.clone()));
        tokio::spawn(events(c.clone()));
        tokio::spawn(follow(c.clone()));
    });
    shared
}

/// Once the window has closed: the stream this panel started is stopped.
pub async fn finish(shared: Arc<Shared>) {
    let Some(at) = shared.attachment.get() else { return };
    let started = std::mem::take(&mut *shared.started.lock().unwrap());
    for stream in started {
        let _ = tokio::time::timeout(Duration::from_secs(2), at.stop_stream(&shared.unit, &stream)).await;
    }
}

async fn command(c: &Ctx, r#type: &str, payload: Value) -> Result<String, String> {
    match c.at.command(&c.unit, r#type, payload.to_string().as_bytes()).await {
        Ok(ack) => match ack.outcome {
            2 => Ok(ack.line),
            1 => Err(format!("still running — {}", ack.line)),
            _ => Err(ack.line),
        },
        Err(e) => Err(e.to_string()),
    }
}

async fn ask(c: &Ctx, r#type: &str, payload: Value) -> Result<Value, String> {
    let answer = c.at.ask(&c.unit, r#type, payload.to_string().as_bytes()).await.map_err(|e| e.to_string())?;
    serde_json::from_slice(&answer).map_err(|e| e.to_string())
}

fn log(c: &Ctx, line: String) {
    let mut l = c.log.lock().unwrap();
    l.lines.push_front(format!("+{:>8.3}s  {line}", c.t0.elapsed().as_secs_f32()));
    l.lines.truncate(MAX_EVENTS);
    l.dirty = true;
}

/// The process selected, and whether a command may act on it.
async fn details(c: &Ctx, pid: i64, start: u64) {
    let (title, detail, acts) = match ask(c, DETAILS, json!({ "pid": pid, "start": start })).await {
        Ok(d) => {
            let title = format!("{} ({pid}) — {}, nice {}", d["name"].as_str().unwrap_or(""), d["user"].as_str().unwrap_or(""), d["nice"]);
            let mut parts = vec![];
            if let Some(e) = d["executable"].as_str() {
                parts.push(e.to_string());
            }
            if let Some(o) = d["owner"].as_str() {
                parts.push(format!("in {o}"));
            }
            if let Some(n) = d["open_files"].as_u64() {
                parts.push(format!("{n} open files"));
            }
            let acts = d["guard"]["acts"].as_bool().unwrap_or(false);
            if !acts {
                parts.push(format!("no command acts on it: {}", d["guard"]["reason"].as_str().unwrap_or("")));
            }
            (title, parts.join("  ·  "), acts)
        }
        // The Core says whose refusal it carries; the window needs only the reason.
        Err(e) => (format!("pid {pid}"), e.strip_prefix("unit.failed: ").unwrap_or(&e).to_string(), false),
    };
    let _ = c.ui.upgrade_in_event_loop(move |u| {
        u.set_selected_title(title.into());
        u.set_selected_detail(detail.into());
        u.set_selected_acts(acts);
    });
}

async fn follow(c: Ctx) {
    loop {
        match c.at.subscribe_stream(&c.unit, TOP).await {
            Ok(mut delivery) => {
                if !delivery.flowing {
                    match c.at.start_stream(&c.unit, TOP).await {
                        Ok(_) => c.shared.started.lock().unwrap().push(TOP.to_string()),
                        Err(e) => log(&c, format!("{TOP} cannot be started: {e}")),
                    }
                }
                // Subscribed first, then asked: what the stream brings at or below the answer is dropped.
                let mut seen = 0u64;
                match ask(&c, TOP, json!({})).await {
                    Ok(v) => {
                        seen = v["sequence"].as_u64().unwrap_or(0);
                        on_reading(&c, v);
                    }
                    Err(e) => say(&c.ui, format!("{TOP} cannot be asked: {e}")),
                }
                loop {
                    match delivery.next().await {
                        Ok(Some(frame)) => {
                            let Ok(v) = serde_json::from_slice::<Value>(&frame.payload) else { continue };
                            let sequence = v["sequence"].as_u64().unwrap_or(0);
                            if sequence > seen {
                                seen = sequence;
                                on_reading(&c, v);
                            }
                        }
                        Ok(None) => break,
                        Err(e) => {
                            log(&c, format!("{TOP}: {e}"));
                            break;
                        }
                    }
                }
                log(&c, format!("{TOP}: the delivery ended; subscribing again"));
            }
            Err(e) => log(&c, format!("{TOP} cannot be subscribed to: {e}")),
        }
        sleep(AGAIN).await;
    }
}

fn rows_of(v: &Value, by_memory: bool) -> Vec<ProcRow> {
    let list = v[if by_memory { "by_memory" } else { "by_cpu" }].as_array().cloned().unwrap_or_default();
    let top = list
        .iter()
        .map(|e| if by_memory { e["rss_bytes"].as_f64().unwrap_or(0.0) } else { e["cpu_percent"].as_f64().unwrap_or(0.0) })
        .fold(0.0f64, f64::max)
        .max(if by_memory { 1.0 } else { 100.0 });
    list.iter()
        .map(|e| {
            let figure = if by_memory { e["rss_bytes"].as_f64().unwrap_or(0.0) } else { e["cpu_percent"].as_f64().unwrap_or(0.0) };
            ProcRow {
                pid: e["pid"].as_i64().unwrap_or(0) as i32,
                start: e["start"].as_u64().unwrap_or(0).to_string().into(),
                name: e["name"].as_str().unwrap_or("").into(),
                user: e["user"].as_str().unwrap_or("").into(),
                cpu: format!("{:.1}", e["cpu_percent"].as_f64().unwrap_or(0.0)).into(),
                memory: bytes(e["rss_bytes"].as_u64().unwrap_or(0)).into(),
                state: e["state"].as_str().unwrap_or("").into(),
                nice: e["nice"].as_i64().unwrap_or(0) as i32,
                share: (figure / top) as f32,
            }
        })
        .collect()
}

fn on_reading(c: &Ctx, v: Value) {
    let s = &v["summary"];
    let cpu = format!("{:.0} % of {}", s["cpu_percent"].as_f64().unwrap_or(0.0), s["ncpu"]);
    let load = s["load"].as_array().map(|l| l.iter().map(|x| format!("{:.2}", x.as_f64().unwrap_or(0.0))).collect::<Vec<_>>().join(" ")).unwrap_or_default();
    let total = s["memory"]["total_bytes"].as_u64().unwrap_or(0);
    let used = total.saturating_sub(s["memory"]["available_bytes"].as_u64().unwrap_or(0));
    let memory = format!("{} of {}", bytes(used), bytes(total));
    let t = &s["tasks"];
    let tasks = format!("{} ({} running)", t["total"], t["running"]);
    let sequence = format!("reading #{} over {} ms", v["sequence"], v["window_ms"]);
    let rows = {
        let mut view = c.view.lock().unwrap();
        let rows = rows_of(&v, view.by_memory);
        view.last = v;
        rows
    };
    let _ = c.ui.upgrade_in_event_loop(move |u| {
        u.set_cpu(cpu.into());
        u.set_load(load.into());
        u.set_memory(memory.into());
        u.set_tasks(tasks.into());
        u.set_sequence(sequence.into());
        u.set_rows(ModelRc::new(VecModel::from(rows)));
        if u.get_message() == "Attached" || u.get_message() == "Starting..." {
            u.set_message("Ready".into());
        }
    });
}

async fn events(c: Ctx) {
    let filter = Filter { subject_kind: "unit".into(), subject_identity: c.unit.clone(), ..Default::default() };
    let mut sub = match c.at.subscribe(filter).await {
        Ok(s) => s,
        Err(e) => {
            log(&c, format!("events cannot be subscribed to: {e}"));
            return;
        }
    };
    loop {
        match sub.next().await {
            Ok(Some(sub)) => match sub.carries {
                Some(Carries::Event(e)) => {
                    let detail: Value = serde_json::from_slice(&e.detail).unwrap_or(Value::Null);
                    let line = detail["line"].as_str().map(str::to_string).unwrap_or_else(|| {
                        let d = detail.to_string();
                        if d.len() > 160 { format!("{}…", d.chars().take(160).collect::<String>()) } else { d }
                    });
                    let class = if e.occurrence.is_empty() { String::new() } else { format!(" {}", e.occurrence) };
                    log(&c, format!("event    {} {}{class} [{}] {line}", e.seq, e.r#type, e.severity));
                    // What the person should see at once: a process holding a core or the memory.
                    if e.occurrence.starts_with("processes.") {
                        say(&c.ui, line);
                    }
                }
                Some(Carries::Overflow(_)) => log(&c, "events: the panel fell behind and some were dropped".into()),
                _ => {}
            },
            Ok(None) => break,
            Err(e) => {
                log(&c, format!("events: {e}"));
                break;
            }
        }
    }
}

async fn redraw_events(c: Ctx) {
    let mut tick = interval(EVENTS_REDRAW);
    loop {
        tick.tick().await;
        let rows = {
            let mut l = c.log.lock().unwrap();
            if !l.dirty {
                continue;
            }
            l.dirty = false;
            l.lines.iter().map(|s| SharedString::from(s.as_str())).collect::<Vec<_>>()
        };
        let _ = c.ui.upgrade_in_event_loop(move |u| u.set_events(ModelRc::new(VecModel::from(rows))));
    }
}
