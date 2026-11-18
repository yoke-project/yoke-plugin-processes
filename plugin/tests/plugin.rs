//! The Plugin against a process table that is not the host's: a fake backend stands in for /proc, and a
//! recorder for the Core. No process of the host is read, signalled or reniced here.

use std::sync::{Arc, Mutex};

use processes::backend::{Account, Details, ProcError, Process, ProcessBackend, System, Table};
use processes::plugin::*;
use serde_json::Value;
use yoke_sdk::plugin::{Command, Event, Outcome, Question};

fn process(pid: i32, ppid: i32, name: &str, cpu_ticks: u64, rss_bytes: u64) -> Process {
    Process {
        pid,
        ppid,
        name: name.into(),
        state: 'S',
        uid: 1000,
        user: "dev".into(),
        threads: 1,
        priority: 20,
        start: 1000 + pid as u64,
        rss_bytes,
        virt_bytes: rss_bytes * 4,
        cpu_ticks,
        command_line: None,
        ..Default::default()
    }
}

/// A host of four CPUs at 100 ticks a second: init; a guardian, a Core and its units; a few processes of
/// the account's; another account's; a kernel thread; and the Yoke tool. This unit is pid 500, under the
/// Core at 400. It records every change asked of it, and never makes one.
struct Fake {
    table: Mutex<Table>,
    done: Mutex<Vec<String>>,
}

impl Fake {
    fn new() -> Arc<Fake> {
        let mut kthread = process(2, 0, "kthreadd", 0, 0);
        kthread.kernel_thread = true;
        let mut other = process(66, 1, "postgres", 0, 1 << 20);
        other.user = "postgres".into();
        other.uid = 70;
        let processes = vec![
            process(1, 0, "systemd", 0, 1 << 20),
            kthread,
            process(10, 1, "idle", 0, 2 << 20),
            process(11, 1, "busy", 0, 1 << 20),
            process(12, 1, "fat", 0, 600 << 20),
            process(13, 1, "sshd", 0, 1 << 20),
            process(20, 1, "yoke", 0, 1 << 20),
            other,
            process(300, 1, "yoke-guardian", 0, 1 << 20),
            process(400, 300, "yoke-core", 0, 1 << 20),
            process(500, 400, "processes", 0, 1 << 20),
            process(501, 400, "hw-monitor", 0, 1 << 20),
            process(502, 501, "helper", 0, 1 << 20),
            // Another instance: its Core, and a unit of it, named as the kernel names a unit.
            process(600, 1, "yoke-core", 0, 1 << 20),
            process(601, 600, "3", 0, 1 << 20),
        ];
        Arc::new(Fake {
            table: Mutex::new(Table { system: system(0, 0), processes }),
            done: Mutex::new(Vec::new()),
        })
    }

    /// The next reading: `ticks` more of every CPU's time, `idle` of them idle, and each named process's
    /// own ticks added.
    fn advance(&self, ticks: u64, idle: u64, used: &[(i32, u64)]) {
        let mut t = self.table.lock().unwrap();
        let s = system(t.system.cpu_total + ticks, t.system.cpu_idle + idle);
        t.system = s;
        for (pid, n) in used {
            if let Some(p) = t.processes.iter_mut().find(|p| p.pid == *pid) {
                p.cpu_ticks += n;
            }
        }
    }

    fn done(&self) -> Vec<String> {
        std::mem::take(&mut *self.done.lock().unwrap())
    }
}

fn system(cpu_total: u64, cpu_idle: u64) -> System {
    System {
        cpu_total,
        cpu_idle,
        ncpu: 4,
        clock_ticks: 100,
        boot_time: 1_700_000_000,
        load: [0.5, 0.4, 0.3],
        uptime_s: 1000.0,
        mem_total: 1 << 30,
        mem_available: 1 << 29,
        swap_total: 0,
        swap_free: 0,
    }
}

impl ProcessBackend for Fake {
    fn read(&self, command_lines: bool) -> Result<Table, ProcError> {
        let mut t = self.table.lock().unwrap().clone();
        for p in &mut t.processes {
            p.command_line = (command_lines && !p.kernel_thread).then(|| format!("/usr/bin/{} --token s3cret", p.name));
        }
        Ok(t)
    }
    fn details(&self, pid: i32, command_line: bool) -> Result<Details, ProcError> {
        let t = self.table.lock().unwrap();
        let p = t.processes.iter().find(|p| p.pid == pid).ok_or(ProcError::NotFound(format!("there is no process {pid}")))?;
        Ok(Details {
            executable: Some(format!("/usr/bin/{}", p.name)),
            working_directory: Some("/".into()),
            open_files: Some(4),
            cgroup: "/user.slice/app.slice/x.scope".into(),
            owner: Some("x.scope".into()),
            command_line: command_line.then(|| format!("/usr/bin/{} --token s3cret", p.name)),
            ..Default::default()
        })
    }
    fn signal(&self, pid: i32, start: u64, signal: i32) -> Result<(), ProcError> {
        if pid == 66 {
            return Err(ProcError::PermissionDenied(format!("the kernel does not let this account signal {pid}")));
        }
        self.done.lock().unwrap().push(format!("signal {signal} to {pid}/{start}"));
        Ok(())
    }
    fn renice(&self, pid: i32, start: u64, nice: i32) -> Result<(), ProcError> {
        if nice < 0 {
            return Err(ProcError::PermissionDenied(format!("the kernel does not let this account renice {pid}")));
        }
        self.done.lock().unwrap().push(format!("renice {nice} to {pid}/{start}"));
        Ok(())
    }
    fn account(&self) -> Account {
        Account { euid: 1000, user: "dev".into(), capabilities: Some(0) }
    }
    fn me(&self) -> (i32, i32) {
        (500, 400)
    }
}

#[derive(Default)]
struct Core {
    said: Mutex<Vec<String>>,
}

impl Core {
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.said.lock().unwrap())
    }
    fn push(&self, line: String) {
        self.said.lock().unwrap().push(line);
    }
}

impl Acts for Core {
    async fn answer(&self, _q: &Question, payload: Vec<u8>) -> Result<(), yoke_sdk::base::Error> {
        self.push(format!("answer {}", String::from_utf8_lossy(&payload)));
        Ok(())
    }
    async fn fail(&self, _q: &Question, code: &str, message: &str) -> Result<(), yoke_sdk::base::Error> {
        self.push(format!("fail {code}: {message}"));
        Ok(())
    }
    async fn ack(&self, _c: &Command, outcome: Outcome, line: &str) -> Result<(), yoke_sdk::base::Error> {
        self.push(format!("ack {outcome:?}: {line}"));
        Ok(())
    }
    async fn report(&self, occurrence: &str, severity: u8, line: &str, detail: Value) -> Result<(), yoke_sdk::base::Error> {
        assert_eq!(detail["line"], line, "the detail carries the line a client reads");
        assert_eq!(detail["schema"], SCHEMA);
        self.push(format!("report {occurrence} {severity}: {line}"));
        Ok(())
    }
    async fn emit(&self, stream: &str, payload: Vec<u8>) -> Result<(), yoke_sdk::base::Error> {
        self.push(format!("emit {stream} {}", String::from_utf8_lossy(&payload)));
        Ok(())
    }
}

fn question(r#type: &str, payload: &str) -> Event {
    Event::Question(Question { id: "q-1".into(), r#type: r#type.into(), payload: payload.as_bytes().to_vec() })
}

fn command(r#type: &str, payload: &str) -> Event {
    Event::Command(Command { id: "c-1".into(), r#type: r#type.into(), payload: payload.as_bytes().to_vec() })
}

fn json_of(line: &str, skip: usize) -> Value {
    serde_json::from_str(line.splitn(skip + 1, ' ').nth(skip).unwrap()).unwrap()
}

fn args(a: &str) -> Config {
    Config::from_args(a.split_whitespace().map(String::from))
}

async fn tick(p: &Processes, core: &Core) {
    let t = p.read().await.unwrap();
    p.tick(core, t).await.unwrap();
}

async fn ask(p: &Processes, core: &Core, r#type: &str, payload: &str) -> String {
    handle(core, &question(r#type, payload), p).await.unwrap();
    core.take().pop().unwrap()
}

async fn act(p: &Processes, core: &Core, r#type: &str, payload: &str) -> String {
    handle(core, &command(r#type, payload), p).await.unwrap();
    core.take().pop().unwrap()
}

#[test]
fn the_manifest_kept_is_the_manifest_declared() {
    assert_eq!(declaration().manifest(), include_str!("../com.yoke.processes.yaml"));
}

#[test]
fn every_object_declared_has_one_capability() {
    let d = declaration();
    assert_eq!(d.capabilities.len(), d.queries.len() + d.commands.len() + d.streams.len() + d.occurrences.len());
}

#[test]
fn the_application_sets_the_rate_the_alarms_and_what_commands_may_touch() {
    let c = args("--interval-ms 500 --top 5 --command-lines --allow sleep* --protect sshd --for-seconds 4 --hog-cpu-percent 50 --unknown");
    assert_eq!((c.interval_ms, c.top, c.command_lines, c.for_seconds, c.hog_cpu_percent), (500, 5, true, 4, 50.0));
    assert_eq!((c.policy.allow.as_slice(), c.policy.protect.as_slice()), (&["sleep*".to_string()][..], &["sshd".to_string()][..]));
    let d = args("--interval-ms 0 --top 1000");
    assert_eq!((d.interval_ms, d.top, d.command_lines), (2000, 10, false), "a value out of range leaves the default");
    assert!(matches("yoke*", "yoke-core") && matches("*sh*d", "sshd") && !matches("sleep", "sleepy"));
}

#[tokio::test]
async fn the_cpu_is_measured_between_two_readings_and_the_first_states_a_window_of_zero() {
    let (fake, core) = (Fake::new(), Core::default());
    let p = Processes::new(Ok(fake.clone()), args(""));
    tick(&p, &core).await;
    let first = json_of(&ask(&p, &core, TOP, "").await, 1);
    assert_eq!((first["sequence"].as_u64(), first["window_ms"].as_u64()), (Some(1), Some(0)));
    assert_eq!(first["by_cpu"][0]["cpu_percent"], 0.0);

    // 800 ticks of four CPUs is two seconds; busy used 150 of them, a core and a half; 400 were idle.
    fake.advance(800, 400, &[(11, 150), (10, 2)]);
    tick(&p, &core).await;
    let r = json_of(&ask(&p, &core, TOP, "{}").await, 1);
    assert_eq!((r["sequence"].as_u64(), r["window_ms"].as_u64()), (Some(2), Some(2000)));
    assert_eq!(r["summary"]["cpu_percent"], 50.0);
    assert_eq!(r["summary"]["tasks"]["total"], 15);
    assert_eq!(r["by_cpu"][0]["name"], "busy");
    assert_eq!(r["by_cpu"][0]["cpu_percent"], 75.0, "a share of one core: 150 of 200 ticks a CPU");
    assert_eq!(r["by_memory"][0]["name"], "fat");
    assert_eq!(r["by_cpu"].as_array().unwrap().len(), 10, "the top carries as many as the application says");
    assert!(r["by_cpu"][0].get("command_line").is_none(), "the top never carries a command line");
}

#[tokio::test]
async fn the_stream_flows_only_while_activated_and_is_given_the_latest_reading_at_once() {
    let (fake, core) = (Fake::new(), Core::default());
    let p = Processes::new(Ok(fake.clone()), args("--top 3"));
    tick(&p, &core).await;
    assert!(core.take().is_empty(), "nothing is emitted while the stream does not flow");
    p.activated(&core, TOP).await.unwrap();
    let said = core.take();
    assert_eq!(json_of(&said[0], 2)["sequence"], 1);
    tick(&p, &core).await;
    let said = core.take();
    let frame = json_of(&said[0], 2);
    assert_eq!(frame["sequence"], 2);
    assert_eq!(frame["by_memory"].as_array().unwrap().len(), 3);
    p.stopped(TOP);
    tick(&p, &core).await;
    assert!(core.take().is_empty());
}

#[tokio::test]
async fn a_late_interface_joins_the_answer_and_the_stream_without_a_gap() {
    let (fake, core) = (Fake::new(), Core::default());
    let p = Processes::new(Ok(fake.clone()), args(""));
    // Readings before anyone watches still count.
    for _ in 0..3 {
        tick(&p, &core).await;
    }
    // The interface subscribes and starts the stream; the latest reading and one more flow before its
    // question is answered, and two after.
    p.activated(&core, TOP).await.unwrap();
    tick(&p, &core).await;
    let mut said = core.take();
    let answer = json_of(&ask(&p, &core, TOP, "").await, 1);
    tick(&p, &core).await;
    tick(&p, &core).await;
    said.extend(core.take());
    let at = answer["sequence"].as_u64().unwrap();
    assert_eq!(at, 4);
    let frames: Vec<u64> = said.iter().map(|l| json_of(l, 2)["sequence"].as_u64().unwrap()).collect();
    assert_eq!(frames, [3, 4, 5, 6], "every frame carries its sequence, counted from the unit's first reading");
    let mut seen = vec![at];
    seen.extend(frames.into_iter().filter(|&n| n > at));
    assert!(seen.windows(2).all(|w| w[1] == w[0] + 1), "the answer and what follows it leave a gap: {seen:?}");
}

#[tokio::test]
async fn the_list_comes_by_pages_and_carries_no_command_line_unless_the_application_says() {
    let (fake, core) = (Fake::new(), Core::default());
    let p = Processes::new(Ok(fake.clone()), args(""));
    tick(&p, &core).await;
    let page = json_of(&ask(&p, &core, LIST, r#"{"offset":2,"limit":3}"#).await, 1);
    assert_eq!((page["total"].as_u64(), page["matched"].as_u64(), page["offset"].as_u64()), (Some(15), Some(15), Some(2)));
    let pids: Vec<i64> = page["processes"].as_array().unwrap().iter().map(|e| e["pid"].as_i64().unwrap()).collect();
    assert_eq!(pids, [10, 11, 12]);
    assert_eq!(page["command_lines"], false);
    assert!(page["processes"][0].get("command_line").is_none());
    assert_eq!(page["processes"][0]["start"], 1010, "with the pid, the start names the process");

    let mine = json_of(&ask(&p, &core, LIST, r#"{"user":"postgres"}"#).await, 1);
    assert_eq!(mine["matched"], 1);
    let yoke = json_of(&ask(&p, &core, LIST, r#"{"name":"yoke*","sort":"name"}"#).await, 1);
    let names: Vec<&str> = yoke["processes"].as_array().unwrap().iter().map(|e| e["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["yoke", "yoke-core", "yoke-core", "yoke-guardian"]);
    let fat = json_of(&ask(&p, &core, LIST, r#"{"sort":"memory","limit":1}"#).await, 1);
    assert_eq!(fat["processes"][0]["name"], "fat");

    assert!(ask(&p, &core, LIST, r#"{"limit":501}"#).await.starts_with("fail invalid: limit runs from 1 to 500"));
    assert!(ask(&p, &core, LIST, r#"{"sort":"age"}"#).await.starts_with("fail invalid: sort is"));
    assert!(ask(&p, &core, LIST, r#"{"page":1}"#).await.starts_with("fail invalid: the payload is not what processes.list takes"));

    let p = Processes::new(Ok(fake.clone()), args("--command-lines"));
    tick(&p, &core).await;
    let page = json_of(&ask(&p, &core, LIST, r#"{"limit":3}"#).await, 1);
    assert_eq!(page["processes"][0]["command_line"], "/usr/bin/systemd --token s3cret");
    assert_eq!(page["processes"][1]["command_line"], Value::Null, "a kernel thread has none");
}

#[tokio::test]
async fn the_details_say_whether_a_command_may_act_on_the_process() {
    let (fake, core) = (Fake::new(), Core::default());
    let p = Processes::new(Ok(fake.clone()), args("--protect sshd"));
    tick(&p, &core).await;
    let d = json_of(&ask(&p, &core, DETAILS, r#"{"pid":11}"#).await, 1);
    assert_eq!((d["name"].as_str(), d["executable"].as_str(), d["open_files"].as_u64()), (Some("busy"), Some("/usr/bin/busy"), Some(4)));
    assert_eq!(d["guard"]["acts"], true);
    assert_eq!(d["command_lines"], false);
    assert!(d.get("command_line").is_none());
    let d = json_of(&ask(&p, &core, DETAILS, r#"{"pid":400}"#).await, 1);
    assert_eq!((d["guard"]["acts"].as_bool(), d["guard"]["code"].as_str()), (Some(false), Some("protected")));
    let d = json_of(&ask(&p, &core, DETAILS, r#"{"pid":13}"#).await, 1);
    assert_eq!(d["guard"]["reason"], "sshd (13) is protected by the application");
    assert_eq!(ask(&p, &core, DETAILS, r#"{"pid":9999}"#).await, "fail not_found: there is no process 9999");
    assert_eq!(ask(&p, &core, DETAILS, r#"{"pid":11,"start":1}"#).await, "fail not_found: pid 11 is now another process");

    let p = Processes::new(Ok(fake.clone()), args("--command-lines"));
    let d = json_of(&ask(&p, &core, DETAILS, r#"{"pid":11}"#).await, 1);
    assert_eq!(d["command_line"], "/usr/bin/busy --token s3cret");
    assert_eq!(d["cpu_percent"], Value::Null, "a process no reading has measured has no CPU figure");
}

#[tokio::test]
async fn the_permissions_say_what_the_account_may_do_and_what_the_application_protects() {
    let (fake, core) = (Fake::new(), Core::default());
    let p = Processes::new(Ok(fake.clone()), args("--allow sleep* --protect sshd"));
    let v = json_of(&ask(&p, &core, PERMISSIONS, "").await, 1);
    assert_eq!(v["account"]["uid"], 1000);
    assert_eq!(v["capabilities"]["kill"], false);
    assert_eq!(v["may"][0]["result"], "yes");
    assert_eq!(v["may"][1]["result"], "no");
    assert_eq!(v["application"]["allow"][0], "sleep*");
    assert_eq!(v["application"]["protect"][0], "sshd");
    let yoke: Vec<i64> = v["runs_yoke"].as_array().unwrap().iter().map(|x| x.as_i64().unwrap()).collect();
    assert_eq!(yoke, [1, 300, 400, 500, 501, 502, 600, 601], "this unit, what is above it up to init, and every unit under a Core");
}

#[tokio::test]
async fn a_signal_reaches_only_what_the_application_allows_and_never_what_runs_yoke() {
    let (fake, core) = (Fake::new(), Core::default());
    let p = Processes::new(Ok(fake.clone()), args("--protect sshd"));
    assert_eq!(act(&p, &core, SIGNAL, r#"{"pid":11,"signal":"term"}"#).await, "ack Done: SIGTERM sent to busy (11)");
    assert_eq!(act(&p, &core, SIGNAL, r#"{"pid":12,"start":1012,"signal":"SIGSTOP"}"#).await, "ack Done: SIGSTOP sent to fat (12)");
    assert_eq!(fake.done(), ["signal 15 to 11/1011", "signal 19 to 12/1012"]);

    for (pid, why) in [
        (1, "pid 1 is the host's init"),
        (2, "kthreadd (2) is a thread of the kernel"),
        (300, "yoke-guardian (300) runs Yoke"),
        (400, "yoke-core (400) runs Yoke"),
        (500, "processes (500) runs Yoke"),
        (501, "hw-monitor (501) runs Yoke"),
        (502, "helper (502) runs Yoke"),
        (601, "3 (601) runs Yoke"),
        (20, "yoke (20) is a program of Yoke"),
        (13, "sshd (13) is protected by the application"),
    ] {
        let said = act(&p, &core, SIGNAL, &format!(r#"{{"pid":{pid},"signal":"KILL"}}"#)).await;
        assert!(said.starts_with(&format!("ack Failed: protected: {why}")), "{said}");
    }
    assert_eq!(act(&p, &core, SIGNAL, r#"{"pid":66,"signal":"TERM"}"#).await,
        "ack Failed: permission_denied: the kernel does not let this account signal 66");
    assert_eq!(act(&p, &core, SIGNAL, r#"{"pid":11,"start":7,"signal":"TERM"}"#).await,
        "ack Failed: not_found: pid 11 is now another process");
    assert_eq!(act(&p, &core, SIGNAL, r#"{"pid":9999,"signal":"TERM"}"#).await, "ack Failed: not_found: there is no process 9999");
    assert!(act(&p, &core, SIGNAL, r#"{"pid":11,"signal":"SEGV"}"#).await.starts_with("ack Failed: invalid: SEGV is not a signal"));
    assert!(act(&p, &core, SIGNAL, r#"{"pid":11}"#).await.starts_with("ack Failed: invalid: the payload is not what processes.signal takes"));
    assert!(fake.done().is_empty(), "nothing refused reached the kernel");

    let p = Processes::new(Ok(fake.clone()), args("--allow b*"));
    assert_eq!(act(&p, &core, SIGNAL, r#"{"pid":11,"signal":"HUP"}"#).await, "ack Done: SIGHUP sent to busy (11)");
    assert_eq!(act(&p, &core, SIGNAL, r#"{"pid":12,"signal":"HUP"}"#).await,
        "ack Failed: not_allowed: fat (12) is not among the processes the application allows");
    assert_eq!(fake.done(), ["signal 1 to 11/1011"]);
}

#[tokio::test]
async fn a_renice_is_bounded_guarded_and_left_to_the_kernel() {
    let (fake, core) = (Fake::new(), Core::default());
    let p = Processes::new(Ok(fake.clone()), args(""));
    assert_eq!(act(&p, &core, RENICE, r#"{"pid":11,"nice":5}"#).await, "ack Done: the nice of busy (11) is 5");
    assert_eq!(act(&p, &core, RENICE, r#"{"pid":11,"nice":-5}"#).await,
        "ack Failed: permission_denied: the kernel does not let this account renice 11");
    assert_eq!(act(&p, &core, RENICE, r#"{"pid":11,"nice":20}"#).await,
        "ack Failed: invalid: a nice value runs from -20 to 19, and 20 is not one");
    assert!(act(&p, &core, RENICE, r#"{"pid":400,"nice":10}"#).await.starts_with("ack Failed: protected: yoke-core (400) runs Yoke"));
    assert_eq!(fake.done(), ["renice 5 to 11/1011"]);
}

#[tokio::test]
async fn a_hog_is_reported_once_it_has_held_and_again_only_after_it_let_go() {
    let (fake, core) = (Fake::new(), Core::default());
    // Two readings make the duration.
    let p = Processes::new(Ok(fake.clone()), args("--interval-ms 1000 --for-seconds 2 --hog-cpu-percent 90 --hog-memory-percent 90"));
    tick(&p, &core).await;
    let said = core.take();
    assert!(said.is_empty(), "{said:?}");
    // busy at a full core (100 of 100 ticks a CPU), twice: reported at the second.
    fake.advance(400, 0, &[(11, 100)]);
    tick(&p, &core).await;
    assert!(core.take().is_empty());
    fake.advance(400, 0, &[(11, 100)]);
    tick(&p, &core).await;
    assert_eq!(core.take(), [format!("report {CPU_HOG} 30: busy (11) at 100 % of a core for 2 s")]);
    fake.advance(400, 0, &[(11, 100)]);
    tick(&p, &core).await;
    assert!(core.take().is_empty(), "still holding: not reported again");
    // It lets go, then holds again: reported again.
    fake.advance(400, 0, &[(11, 10)]);
    tick(&p, &core).await;
    fake.advance(400, 0, &[(11, 95)]);
    tick(&p, &core).await;
    fake.advance(400, 0, &[(11, 95)]);
    tick(&p, &core).await;
    assert_eq!(core.take(), [format!("report {CPU_HOG} 30: busy (11) at 95 % of a core for 2 s")]);

    // fat grows past half the memory.
    fake.table.lock().unwrap().processes.iter_mut().find(|p| p.pid == 12).unwrap().rss_bytes = 600 << 20;
    fake.table.lock().unwrap().system.mem_total = 1 << 30;
    let p = Processes::new(Ok(fake.clone()), args("--interval-ms 1000 --for-seconds 2 --hog-memory-percent 50"));
    tick(&p, &core).await;
    tick(&p, &core).await;
    assert_eq!(core.take(), [format!("report {MEMORY_HOG} 50: fat (12) holds 59 % of the memory for 2 s")]);
}

#[tokio::test]
async fn without_a_process_table_every_question_and_command_is_failed_with_the_reason() {
    let core = Core::default();
    let p = Processes::new(Err(ProcError::Unavailable("/proc is not a proc file system".into())), Config::default());
    for q in QUERIES {
        let payload = if q == DETAILS { r#"{"pid":11}"# } else { "" };
        assert!(ask(&p, &core, q, payload).await.starts_with("fail unavailable: "), "{q}");
    }
    assert!(act(&p, &core, SIGNAL, r#"{"pid":11,"signal":"TERM"}"#).await.starts_with("ack Failed: unavailable: "));
    let read = p.read().await;
    assert_eq!(p.health(&read).map(|h| h.0), Some(50));
    assert_eq!(p.health(&read), None, "a failure is said once");
}

#[tokio::test]
async fn before_the_first_reading_the_top_is_failed_as_unavailable() {
    let (fake, core) = (Fake::new(), Core::default());
    let p = Processes::new(Ok(fake), Config::default());
    assert_eq!(ask(&p, &core, TOP, "").await, "fail unavailable: the table has not been read yet");
}
