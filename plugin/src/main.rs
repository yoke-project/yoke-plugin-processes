//! processes: the host's processes as a Yoke Plugin unit.

use std::sync::Arc;
use std::time::Duration;

use processes::backend::{ProcessBackend, Procfs};
use processes::plugin::{declaration, handle, Config, Processes};
use yoke_sdk::plugin::{start, Event};

#[tokio::main]
async fn main() {
    // `processes --manifest` prints the Manifest the declaration generates, which the bundle carries.
    if std::env::args().nth(1).as_deref() == Some("--manifest") {
        print!("{}", declaration().manifest());
        return;
    }
    let unit = match start(&declaration()).await {
        Ok(unit) => Arc::new(unit),
        Err(err) => {
            eprintln!("processes: {err}");
            std::process::exit(1);
        }
    };
    // The interval, the top, the alarms and what commands may touch are the application's, among the
    // unit's arguments.
    let config = Config::from_args(std::env::args().skip(1));
    let interval = Duration::from_millis(config.interval_ms);
    let backend = Procfs::new().map(|b| Arc::new(b) as Arc<dyn ProcessBackend>);
    if let Err(e) = &backend {
        if let Err(err) = unit.health(50, &format!("no process table: {e}")).await {
            eprintln!("processes: {err}");
        }
    }
    let processes = Processes::new(backend, config);
    // The first reading: what the CPU figures of the next one are measured against.
    let first = processes.read().await;
    if let Some((grade, line)) = processes.health(&first) {
        if let Err(err) = unit.health(grade, &line).await {
            eprintln!("processes: {err}");
        }
    }
    if let Ok(table) = first {
        if let Err(err) = processes.tick(unit.as_ref(), table).await {
            eprintln!("processes: {err}");
        }
    }
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
    // After a suspension the missed readings are skipped, not caught up in a burst.
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("processes listens for SIGTERM");
    loop {
        tokio::select! {
            event = unit.next() => match event {
                None | Some(Event::Ended(_)) => return,
                Some(Event::Activated(a)) => {
                    if let Err(err) = processes.activated(unit.as_ref(), &a.stream).await {
                        eprintln!("processes: {err}");
                    }
                }
                Some(Event::Stopped { stream }) => processes.stopped(&stream),
                // Each on its own task: a question that reads /proc holds no other question or command.
                Some(event) => {
                    let (unit, processes) = (unit.clone(), processes.clone());
                    tokio::spawn(async move {
                        if let Err(err) = handle(unit.as_ref(), &event, &processes).await {
                            eprintln!("processes: {err}");
                        }
                    });
                }
            },
            _ = ticker.tick() => {
                let read = processes.read().await;
                if let Some((grade, line)) = processes.health(&read) {
                    if let Err(err) = unit.health(grade, &line).await {
                        eprintln!("processes: {err}");
                    }
                }
                if let Ok(table) = read {
                    if let Err(err) = processes.tick(unit.as_ref(), table).await {
                        eprintln!("processes: {err}");
                    }
                }
            }
            _ = term.recv() => {
                // Asked to stop: close the Session in order, and leave once it has ended.
                let _ = unit.close().await;
                while let Some(event) = unit.next().await {
                    if matches!(event, Event::Ended(_)) {
                        break;
                    }
                }
                return;
            }
        }
    }
}
