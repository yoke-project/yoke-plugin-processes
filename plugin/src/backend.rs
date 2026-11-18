//! The host's process table, read from /proc, and the two system calls that act on a process.
//!
//! [`Procfs`] reads `/proc` at fixed places and `/etc/passwd` for the names of the accounts, and knows
//! nothing of Yoke. It never opens `/proc/<pid>/environ`, and reads a command line only when asked to.
//! A signal is sent through a descriptor of the process (`pidfd_open`), after checking that the process
//! it names is still the one that was meant, so a pid the kernel has given to another process in between
//! is never signalled.

use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The longest command line carried, in characters; a longer one is cut and ends with `…`.
pub const MAX_COMMAND_LINE: usize = 1024;

#[derive(Debug, Clone, PartialEq)]
pub enum ProcError {
    /// /proc cannot be read.
    Unavailable(String),
    /// No such process, or the pid now names another one.
    NotFound(String),
    /// The kernel said no.
    PermissionDenied(String),
    Invalid(String),
    Os(String),
}

impl std::fmt::Display for ProcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProcError::Unavailable(m)
            | ProcError::NotFound(m)
            | ProcError::PermissionDenied(m)
            | ProcError::Invalid(m)
            | ProcError::Os(m) => write!(f, "{m}"),
        }
    }
}

/// One process as one reading of /proc saw it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Process {
    pub pid: i32,
    pub ppid: i32,
    /// The kernel's name for it (`comm`), at most 15 characters.
    pub name: String,
    /// One letter, as /proc says it: R S D T t Z I X.
    pub state: char,
    pub uid: u32,
    /// The account's name, or the uid as text where /etc/passwd has none.
    pub user: String,
    pub threads: u32,
    pub nice: i32,
    pub priority: i32,
    /// When it started, in clock ticks after boot: with the pid, it names one process.
    pub start: u64,
    pub rss_bytes: u64,
    pub virt_bytes: u64,
    /// User and system time, in clock ticks.
    pub cpu_ticks: u64,
    pub kernel_thread: bool,
    /// Only where a command line was asked for, and readable.
    pub command_line: Option<String>,
}

/// The machine as a whole, at the same reading.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct System {
    /// Every CPU's time and its idle time, in clock ticks since boot.
    pub cpu_total: u64,
    pub cpu_idle: u64,
    pub ncpu: u32,
    pub clock_ticks: u64,
    /// Unix seconds.
    pub boot_time: u64,
    pub load: [f64; 3],
    pub uptime_s: f64,
    pub mem_total: u64,
    pub mem_available: u64,
    pub swap_total: u64,
    pub swap_free: u64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Table {
    pub system: System,
    /// By pid.
    pub processes: Vec<Process>,
}

/// What a reading of the table does not carry for one process.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Details {
    pub executable: Option<String>,
    pub working_directory: Option<String>,
    pub open_files: Option<u32>,
    pub cgroup: String,
    /// The systemd unit or the container the cgroup names: `cups.service`, `docker:167ea0b4cbb8`.
    pub owner: Option<String>,
    pub io_read_bytes: Option<u64>,
    pub io_write_bytes: Option<u64>,
    /// Only where it was asked for, and readable.
    pub command_line: Option<String>,
}

/// Who this process is, to the kernel.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Account {
    pub euid: u32,
    pub user: String,
    /// The effective capabilities, where /proc/self/status says them.
    pub capabilities: Option<u64>,
}

pub const CAP_KILL: u32 = 5;
pub const CAP_SYS_PTRACE: u32 = 19;
pub const CAP_SYS_NICE: u32 = 23;

/// The signals a command may send, by the name its payload gives.
pub const SIGNALS: [(&str, i32); 8] = [
    ("TERM", libc::SIGTERM),
    ("KILL", libc::SIGKILL),
    ("STOP", libc::SIGSTOP),
    ("CONT", libc::SIGCONT),
    ("HUP", libc::SIGHUP),
    ("INT", libc::SIGINT),
    ("USR1", libc::SIGUSR1),
    ("USR2", libc::SIGUSR2),
];

/// What the Plugin asks of the host. Every call blocks on the file system or a system call.
pub trait ProcessBackend: Send + Sync + 'static {
    /// One reading of the whole table; with `command_lines`, each process's command line where readable.
    fn read(&self, command_lines: bool) -> Result<Table, ProcError>;
    /// What a reading does not carry for one process; with `command_line`, its command line where readable.
    fn details(&self, pid: i32, command_line: bool) -> Result<Details, ProcError>;
    /// Sends `signal` to the process `pid` started at `start`, and to no other.
    fn signal(&self, pid: i32, start: u64, signal: i32) -> Result<(), ProcError>;
    /// Sets the nice value of the process `pid` started at `start`.
    fn renice(&self, pid: i32, start: u64, nice: i32) -> Result<(), ProcError>;
    fn account(&self) -> Account;
    /// This process and the one that started it.
    fn me(&self) -> (i32, i32);
}

/// The table as /proc says it.
pub struct Procfs {
    root: PathBuf,
    users: HashMap<u32, String>,
    clock_ticks: u64,
    page: u64,
    /// Command lines already read, by (pid, start): a process's own does not change in a way worth rereading.
    command_lines: Mutex<HashMap<(i32, u64), String>>,
}

impl Procfs {
    /// The host's /proc and /etc/passwd.
    pub fn new() -> Result<Procfs, ProcError> {
        Procfs::at("/proc", "/etc/passwd")
    }

    /// A tree laid out as /proc is; the tests point it at one of their own.
    pub fn at(root: impl Into<PathBuf>, passwd: impl AsRef<Path>) -> Result<Procfs, ProcError> {
        let root = root.into();
        if !root.join("stat").exists() {
            return Err(ProcError::Unavailable(format!("{} is not a proc file system", root.display())));
        }
        // SAFETY: sysconf only reads.
        let (clk, page) = unsafe { (libc::sysconf(libc::_SC_CLK_TCK), libc::sysconf(libc::_SC_PAGESIZE)) };
        Ok(Procfs {
            root,
            users: std::fs::read_to_string(passwd).map(|t| parse_passwd(&t)).unwrap_or_default(),
            clock_ticks: if clk > 0 { clk as u64 } else { 100 },
            page: if page > 0 { page as u64 } else { 4096 },
            command_lines: Mutex::new(HashMap::new()),
        })
    }

    fn text(&self, rel: &str) -> Option<String> {
        std::fs::read_to_string(self.root.join(rel)).ok()
    }

    fn user(&self, uid: u32) -> String {
        self.users.get(&uid).cloned().unwrap_or_else(|| uid.to_string())
    }

    fn process(&self, pid: i32, command_line: bool) -> Option<Process> {
        let stat = parse_stat(&self.text(&format!("{pid}/stat"))?)?;
        let uid = std::fs::metadata(self.root.join(pid.to_string())).ok()?.uid();
        let rss_pages = self
            .text(&format!("{pid}/statm"))
            .and_then(|t| parse_statm(&t))
            .map(|(_, r)| r)
            .unwrap_or(stat.rss_pages.max(0) as u64);
        let command_line = if command_line && !stat.kernel_thread {
            let mut cache = self.command_lines.lock().unwrap_or_else(|e| e.into_inner());
            match cache.get(&(pid, stat.start)) {
                Some(c) => Some(c.clone()),
                None => {
                    let c = std::fs::read(self.root.join(format!("{pid}/cmdline"))).ok().map(|b| parse_cmdline(&b))?;
                    cache.insert((pid, stat.start), c.clone());
                    Some(c)
                }
            }
        } else {
            None
        };
        Some(Process {
            pid,
            ppid: stat.ppid,
            name: stat.comm,
            state: stat.state,
            uid,
            user: self.user(uid),
            threads: stat.threads,
            nice: stat.nice as i32,
            priority: stat.priority as i32,
            start: stat.start,
            rss_bytes: rss_pages * self.page,
            virt_bytes: stat.vsize,
            cpu_ticks: stat.utime + stat.stime,
            kernel_thread: stat.kernel_thread,
            command_line,
        })
    }

    /// The start of `pid` as /proc says it now, or why there is none.
    fn start_of(&self, pid: i32) -> Result<u64, ProcError> {
        self.text(&format!("{pid}/stat"))
            .and_then(|t| parse_stat(&t))
            .map(|s| s.start)
            .ok_or_else(|| ProcError::NotFound(format!("there is no process {pid}")))
    }

    fn same(&self, pid: i32, start: u64) -> Result<(), ProcError> {
        if self.start_of(pid)? != start {
            return Err(ProcError::NotFound(format!("pid {pid} is now another process")));
        }
        Ok(())
    }
}

fn os_error(pid: i32, what: &str) -> ProcError {
    let e = std::io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::EPERM) | Some(libc::EACCES) => {
            ProcError::PermissionDenied(format!("the kernel does not let this account {what} {pid}"))
        }
        Some(libc::ESRCH) => ProcError::NotFound(format!("there is no process {pid}")),
        Some(libc::EINVAL) => ProcError::Invalid(format!("{what} {pid}: the kernel calls it invalid")),
        _ => ProcError::Os(format!("{what} {pid}: {e}")),
    }
}

impl ProcessBackend for Procfs {
    fn read(&self, command_lines: bool) -> Result<Table, ProcError> {
        let cpu = self
            .text("stat")
            .and_then(|t| parse_proc_stat(&t))
            .ok_or_else(|| ProcError::Unavailable(format!("{}/stat cannot be read", self.root.display())))?;
        let pids: Vec<i32> = std::fs::read_dir(&self.root)
            .map_err(|e| ProcError::Unavailable(format!("{}: {e}", self.root.display())))?
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok())
            .collect();
        // A process that ends while it is read is simply not in the table.
        let mut processes: Vec<Process> = pids.into_iter().filter_map(|pid| self.process(pid, command_lines)).collect();
        processes.sort_by_key(|p| p.pid);
        if command_lines {
            let live: std::collections::HashSet<(i32, u64)> = processes.iter().map(|p| (p.pid, p.start)).collect();
            self.command_lines.lock().unwrap_or_else(|e| e.into_inner()).retain(|k, _| live.contains(k));
        }
        let mut system = System {
            cpu_total: cpu.total,
            cpu_idle: cpu.idle,
            ncpu: cpu.ncpu,
            clock_ticks: self.clock_ticks,
            boot_time: cpu.btime,
            ..Default::default()
        };
        if let Some(l) = self.text("loadavg").and_then(|t| parse_loadavg(&t)) {
            system.load = l;
        }
        system.uptime_s = self.text("uptime").and_then(|t| t.split_whitespace().next()?.parse().ok()).unwrap_or(0.0);
        if let Some((t, a, st, sf)) = self.text("meminfo").and_then(|t| parse_meminfo(&t)) {
            (system.mem_total, system.mem_available, system.swap_total, system.swap_free) = (t, a, st, sf);
        }
        Ok(Table { system, processes })
    }

    fn details(&self, pid: i32, command_line: bool) -> Result<Details, ProcError> {
        let dir = self.root.join(pid.to_string());
        if pid <= 0 || !dir.join("stat").exists() {
            return Err(ProcError::NotFound(format!("there is no process {pid}")));
        }
        let link = |n: &str| std::fs::read_link(dir.join(n)).ok().map(|p| p.display().to_string());
        let cgroup = self.text(&format!("{pid}/cgroup")).map(|t| parse_cgroup(&t)).unwrap_or_default();
        let io = self.text(&format!("{pid}/io")).and_then(|t| parse_io(&t));
        Ok(Details {
            executable: link("exe"),
            working_directory: link("cwd"),
            open_files: std::fs::read_dir(dir.join("fd")).ok().map(|d| d.count() as u32),
            owner: cgroup_owner(&cgroup),
            cgroup,
            io_read_bytes: io.map(|x| x.0),
            io_write_bytes: io.map(|x| x.1),
            command_line: command_line.then(|| std::fs::read(dir.join("cmdline")).ok().map(|b| parse_cmdline(&b))).flatten(),
        })
    }

    fn signal(&self, pid: i32, start: u64, signal: i32) -> Result<(), ProcError> {
        if pid <= 1 {
            return Err(ProcError::Invalid(format!("pid {pid} is never signalled")));
        }
        // SAFETY: a system call on a positive pid, with no pointer.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) } as i32;
        if fd < 0 {
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOSYS) {
                return Err(os_error(pid, "reach"));
            }
            // A kernel older than 5.3: checked, then signalled by pid.
            self.same(pid, start)?;
            // SAFETY: a system call on a positive pid.
            return match unsafe { libc::kill(pid, signal) } {
                0 => Ok(()),
                _ => Err(os_error(pid, "signal")),
            };
        }
        // The descriptor holds the process: if it is still the one meant now, it is the one signalled.
        let checked = self.same(pid, start);
        let sent = checked.and_then(|_| {
            // SAFETY: a system call on the descriptor just opened, with no siginfo.
            match unsafe { libc::syscall(libc::SYS_pidfd_send_signal, fd, signal, std::ptr::null::<libc::siginfo_t>(), 0) } {
                0 => Ok(()),
                _ => Err(os_error(pid, "signal")),
            }
        });
        // SAFETY: the descriptor is this function's own.
        unsafe { libc::close(fd) };
        sent
    }

    fn renice(&self, pid: i32, start: u64, nice: i32) -> Result<(), ProcError> {
        if pid <= 1 {
            return Err(ProcError::Invalid(format!("pid {pid} is never reniced")));
        }
        self.same(pid, start)?;
        // SAFETY: a system call on a positive pid.
        match unsafe { libc::setpriority(libc::PRIO_PROCESS, pid as libc::id_t, nice) } {
            0 => Ok(()),
            _ => Err(os_error(pid, "renice")),
        }
    }

    fn account(&self) -> Account {
        // SAFETY: a getter.
        let euid = unsafe { libc::geteuid() };
        let capabilities = self.text("self/status").and_then(|s| parse_cap_eff(&s));
        Account { euid, user: self.user(euid), capabilities }
    }

    fn me(&self) -> (i32, i32) {
        // SAFETY: getters.
        unsafe { (libc::getpid(), libc::getppid()) }
    }
}

/// What this crate reads of `/proc/<pid>/stat`.
#[derive(Debug, Clone, PartialEq)]
pub struct Stat {
    pub comm: String,
    pub state: char,
    pub ppid: i32,
    pub kernel_thread: bool,
    pub utime: u64,
    pub stime: u64,
    pub priority: i64,
    pub nice: i64,
    pub threads: u32,
    pub start: u64,
    pub vsize: u64,
    pub rss_pages: i64,
}

/// The kernel's flag for a kernel thread, in the ninth field of `stat`.
const PF_KTHREAD: u64 = 0x0020_0000;

/// `/proc/<pid>/stat`. The name may hold spaces and parentheses, so it is what lies between the first
/// `(` and the last `)`.
pub fn parse_stat(text: &str) -> Option<Stat> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close < open {
        return None;
    }
    let rest: Vec<&str> = text[close + 1..].split_whitespace().collect();
    if rest.len() < 22 {
        return None;
    }
    Some(Stat {
        comm: text[open + 1..close].to_string(),
        state: rest[0].chars().next()?,
        ppid: rest[1].parse().ok()?,
        kernel_thread: rest[6].parse::<u64>().ok()? & PF_KTHREAD != 0,
        utime: rest[11].parse().ok()?,
        stime: rest[12].parse().ok()?,
        priority: rest[15].parse().ok()?,
        nice: rest[16].parse().ok()?,
        threads: rest[17].parse().ok()?,
        start: rest[19].parse().ok()?,
        vsize: rest[20].parse().ok()?,
        rss_pages: rest[21].parse().ok()?,
    })
}

/// `/proc/<pid>/statm`: the size and the resident set, in pages.
pub fn parse_statm(text: &str) -> Option<(u64, u64)> {
    let mut it = text.split_whitespace();
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// `/proc/<pid>/cmdline`: the arguments, joined by spaces, cut at [`MAX_COMMAND_LINE`].
pub fn parse_cmdline(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    let joined = s.split('\0').filter(|a| !a.is_empty()).collect::<Vec<_>>().join(" ");
    if joined.chars().count() > MAX_COMMAND_LINE {
        let mut cut: String = joined.chars().take(MAX_COMMAND_LINE - 1).collect();
        cut.push('…');
        cut
    } else {
        joined
    }
}

/// `/proc/<pid>/io`: the bytes that reached storage, read and written.
pub fn parse_io(text: &str) -> Option<(u64, u64)> {
    let field = |key: &str| text.lines().find_map(|l| l.strip_prefix(key)?.trim().parse().ok());
    Some((field("read_bytes:")?, field("write_bytes:")?))
}

fn status_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        (k == key).then(|| v.trim())
    })
}

/// The effective capabilities in `/proc/<pid>/status`.
pub fn parse_cap_eff(status: &str) -> Option<u64> {
    u64::from_str_radix(status_field(status, "CapEff")?, 16).ok()
}

/// The unified (v2) path in `/proc/<pid>/cgroup`, or the systemd hierarchy on v1; empty where none.
pub fn parse_cgroup(text: &str) -> String {
    let (mut v1_systemd, mut first) = (None, None);
    for line in text.lines() {
        let mut p = line.splitn(3, ':');
        let (Some(id), Some(ctrl), Some(path)) = (p.next(), p.next(), p.next()) else { continue };
        let path = path.trim_end_matches(" (deleted)").to_string();
        if id == "0" && ctrl.is_empty() {
            return path;
        }
        if ctrl == "name=systemd" {
            v1_systemd = Some(path.clone());
        }
        first.get_or_insert(path);
    }
    v1_systemd.or(first).unwrap_or_default()
}

/// The systemd unit or the container a cgroup path names, where it names one.
pub fn cgroup_owner(path: &str) -> Option<String> {
    let comps: Vec<&str> = path.split('/').filter(|c| !c.is_empty()).collect();
    let hex = |id: &str| !id.is_empty() && id.chars().all(|c| c.is_ascii_hexdigit());
    let short = |id: &str| id.chars().take(12).collect::<String>();
    for (i, c) in comps.iter().enumerate() {
        for (prefix, kind) in [("docker-", "docker"), ("libpod-", "podman"), ("cri-containerd-", "containerd"), ("crio-", "crio")] {
            if let Some(id) = c.strip_prefix(prefix).and_then(|r| r.strip_suffix(".scope")) {
                if hex(id) {
                    return Some(format!("{kind}:{}", short(id)));
                }
            }
        }
        if *c == "docker" {
            if let Some(id) = comps.get(i + 1).filter(|id| id.len() >= 12 && hex(id)) {
                return Some(format!("docker:{}", short(id)));
            }
        }
    }
    let last = *comps.last()?;
    [".service", ".scope", ".slice"].iter().any(|s| last.ends_with(s)).then(|| last.to_string())
}

/// The first line of `/proc/stat`, the number of CPUs and the boot time.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct CpuTimes {
    pub total: u64,
    pub idle: u64,
    pub ncpu: u32,
    pub btime: u64,
}

pub fn parse_proc_stat(text: &str) -> Option<CpuTimes> {
    let mut out = CpuTimes::default();
    let mut have = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("cpu ") {
            let v: Vec<u64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
            if v.len() < 5 {
                return None;
            }
            // user nice system idle iowait irq softirq steal; guest is already counted in user.
            out.total = v.iter().take(8).sum();
            out.idle = v[3] + v[4];
            have = true;
        } else if line.starts_with("cpu") {
            out.ncpu += 1;
        } else if let Some(b) = line.strip_prefix("btime ") {
            out.btime = b.trim().parse().unwrap_or(0);
        }
    }
    out.ncpu = out.ncpu.max(1);
    have.then_some(out)
}

pub fn parse_loadavg(text: &str) -> Option<[f64; 3]> {
    let v: Vec<f64> = text.split_whitespace().take(3).filter_map(|f| f.parse().ok()).collect();
    (v.len() == 3).then(|| [v[0], v[1], v[2]])
}

/// MemTotal, MemAvailable, SwapTotal and SwapFree, in bytes.
pub fn parse_meminfo(text: &str) -> Option<(u64, u64, u64, u64)> {
    let kb = |k: &str| -> Option<u64> { Some(status_field(text, k)?.split_whitespace().next()?.parse::<u64>().ok()? * 1024) };
    let total = kb("MemTotal")?;
    let available = kb("MemAvailable").or_else(|| kb("MemFree")).unwrap_or(0);
    Some((total, available, kb("SwapTotal").unwrap_or(0), kb("SwapFree").unwrap_or(0)))
}

/// uid to name, from the text of /etc/passwd; the first name of a uid wins.
pub fn parse_passwd(text: &str) -> HashMap<u32, String> {
    let mut m = HashMap::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if let Some(uid) = f.get(2).and_then(|u| u.parse().ok()) {
            m.entry(uid).or_insert_with(|| f[0].to_string());
        }
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const STAT: &str = "365040 (bat) R 365039 365039 365039 0 -1 4194304 519 0 0 0 7 3 0 0 20 0 2 0 2822655 91344896 2546 18446744073709551615 94591325210624 94591328084000 140720910933408 0 0 0 0 4096 1088 0 0 0 17 5 0 0 0 0 0";

    #[test]
    fn stat_is_read_whatever_the_name_holds() {
        let s = parse_stat(STAT).unwrap();
        assert_eq!((s.comm.as_str(), s.state, s.ppid), ("bat", 'R', 365039));
        assert_eq!((s.utime, s.stime, s.priority, s.nice, s.threads), (7, 3, 20, 0, 2));
        assert_eq!((s.start, s.vsize, s.rss_pages, s.kernel_thread), (2822655, 91344896, 2546, false));
        let s = parse_stat("42 (a) b (c) d)) S 1 42 42 0 -1 4194560 0 0 0 0 1 2 0 0 20 -5 1 0 99 1000 10 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0").unwrap();
        assert_eq!((s.comm.as_str(), s.nice, s.start), ("a) b (c) d)", -5, 99));
        let k = parse_stat("7 (kworker/0:1-eve) I 2 0 0 0 -1 69238880 0 0 0 0 0 5 0 0 20 0 1 0 1234 0 0 18446744073709551615 0 0 0 0 0 0 0 2147483647 0 0 0 0 17 3 0 0 0 0 0").unwrap();
        assert!(k.kernel_thread);
        assert!(parse_stat("").is_none());
        assert!(parse_stat("1 (x) S 1 2").is_none());
        assert!(parse_stat("1 )x( S").is_none());
    }

    #[test]
    fn the_small_files() {
        assert_eq!(parse_statm("22301 2625 2316 703 0 679 0\n"), Some((22301, 2625)));
        assert_eq!(parse_io("rchar: 1\nread_bytes: 4096\nwrite_bytes: 8192\n"), Some((4096, 8192)));
        assert_eq!(parse_io("rchar: 1\n"), None);
        assert_eq!(parse_cmdline(b"sleep\x00600\x00"), "sleep 600");
        assert_eq!(parse_cmdline(&vec![b'a'; 5000]).chars().count(), MAX_COMMAND_LINE);
        assert_eq!(parse_cap_eff("Name:\tx\nCapEff:\t0000000000800020\n"), Some(0x800020));
        assert_eq!(parse_loadavg("2.39 5.10 3.56 2/2694 365050\n"), Some([2.39, 5.10, 3.56]));
        let mi = "MemTotal: 1000 kB\nMemAvailable: 400 kB\nSwapTotal: 100 kB\nSwapFree: 40 kB\n";
        assert_eq!(parse_meminfo(mi), Some((1024000, 409600, 102400, 40960)));
        let m = parse_passwd("root:x:0:0:root:/root:/bin/sh\nbad\nme:x:1000:1000::/home/me:/bin/sh\ndup:x:0:0::/:/bin/false\n");
        assert_eq!((m[&0].as_str(), m[&1000].as_str(), m.len()), ("root", "me", 2));
    }

    #[test]
    fn a_cgroup_names_its_owner() {
        assert_eq!(parse_cgroup("0::/system.slice/cups.service\n"), "/system.slice/cups.service");
        assert_eq!(parse_cgroup("12:cpu:/docker/aa\n1:name=systemd:/system.slice/ssh.service\n"), "/system.slice/ssh.service");
        assert_eq!(cgroup_owner("/system.slice/cups.service").as_deref(), Some("cups.service"));
        assert_eq!(
            cgroup_owner("/system.slice/docker-167ea0b4cbb865622f97c7b0a0cb69d64cc9e9f81caca0ae87d047f6206c6e8d.scope").as_deref(),
            Some("docker:167ea0b4cbb8")
        );
        assert_eq!(cgroup_owner("/"), None);
    }

    fn put(root: &Path, rel: &str, text: &[u8]) {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }

    fn stat_line(pid: i32, comm: &str, ticks: u64, start: u64) -> String {
        format!("{pid} ({comm}) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 {ticks} 0 0 0 20 0 3 0 {start} 1048576 25 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0\n")
    }

    #[test]
    fn a_tree_laid_out_as_proc_is_read_and_its_environment_never() {
        let root = std::env::temp_dir().join(format!("processes-procfs-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        put(&root, "stat", b"cpu  100 0 0 100 0 0 0 0 0 0\ncpu0 1 0 0 1 0 0 0 0 0 0\nbtime 1700000000\n");
        put(&root, "meminfo", b"MemTotal: 1000 kB\nMemAvailable: 400 kB\n");
        put(&root, "10/stat", stat_line(10, "we ird) (name", 50, 500).as_bytes());
        put(&root, "10/cmdline", b"prog\0--token\0s3cret\0");
        put(&root, "10/environ", b"SECRET=1\0");
        put(&root, "12/stat", b"garbage");
        let p = Procfs::at(&root, "/nonexistent").unwrap();
        let t = p.read(false).unwrap();
        assert_eq!(t.processes.len(), 1, "what does not read is not a process");
        assert_eq!(t.processes[0].name, "we ird) (name");
        assert_eq!(t.processes[0].command_line, None, "a command line is read only when asked for");
        assert_eq!(t.system.ncpu, 1);
        assert_eq!(t.system.mem_total, 1024000);
        let t = p.read(true).unwrap();
        assert_eq!(t.processes[0].command_line.as_deref(), Some("prog --token s3cret"));
        assert!(matches!(p.details(99, false), Err(ProcError::NotFound(_))));
        assert!(Procfs::at("/nonexistent-proc", "/etc/passwd").is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
