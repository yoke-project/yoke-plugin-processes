# processes

A Yoke Plugin that reads the host's processes from /proc — every process, the busiest by CPU and by
memory, the details of one — and signals or renices a process where the application allows it.

| | |
| --- | --- |
| questions | `processes.list` (by pages: `offset`, `limit` up to 500, `sort`, `user`, `name`), `processes.top` (the summary and the busiest, with its sequence), `processes.details` `{"pid", "start"}`, `processes.permissions` |
| commands | `processes.signal` `{"pid", "start", "signal": "TERM" \| "KILL" \| "STOP" \| "CONT" \| "HUP" \| "INT" \| "USR1" \| "USR2"}`, `processes.renice` `{"pid", "start", "nice": -20..19}` |
| streams | `processes.top`: a reading at every interval, while it flows |
| occurrences | `processes.cpu.hog` (30), `processes.memory.hog` (50): one process past its threshold for long enough |

Every payload is JSON and states `schema`; a question with no input takes `{}`. Every occurrence carries
its facts as JSON in its detail — `line`, and the process — which is what an interface client receives.

**The usage figures are a periodic reading.** The table is read at the interval the application sets, and
every reading carries `sequence`: the count of readings since the unit started, whether or not the stream
flowed. CPU is measured between two readings, as a share of one core, over the `window_ms` the reading
states; the first reading has nothing to compare and states a window of zero. The stream is emitted only
while it flows. **An interface that attaches late** subscribes to `processes.top`, then asks it, and drops
what the stream brings at or below the sequence it was answered with.

**Reading is never limited, and always bounded**: the list comes by pages, the top by a count, and no answer
grows past what a frame holds. A process's environment is never read. Its command line may hold a password
or a token, so it is carried only where the application says `--command-lines`, and then cut at 1024
characters; the top never carries one.

**Acting is guarded.** A command names a process by its `pid` and, where it can, by the `start` a reading
stated: a pid that has since become another process is failed as `not_found`, and a signal goes through a
descriptor of the process, never to whatever holds the pid by then. The application decides which
processes commands may touch with `--allow <pattern>` and `--protect <pattern>` among the unit's arguments,
on the process's name, `*` matching any run of characters. Whatever the application says, PID 1, the
kernel's threads, any program named `yoke*`, and the Core — with what started it and every one of its
units — are protected, and so is every other Core on the host with its units: the Plugin never signals
what runs Yoke. A unit is known by where it runs, under a Core, and not by its name. The kernel's permissions still decide the
rest, and `processes.permissions` says what the account may do. A refusal is failed as `protected`,
`not_allowed` or `permission_denied`.

The application sets among the unit's arguments `--interval-ms` (2000), `--top` (10, at most 100),
`--hog-cpu-percent` (90, of one core), `--hog-memory-percent` (25, of the host's memory), `--for-seconds`
(30), `--command-lines` (off), and `--allow` and `--protect` as many times as needed. The unit reads
`/proc` and `/etc/passwd` at their fixed places, and needs nothing from the host's environment.

Nothing is granted by declaring it: an operator grants each `query.*.answer`, `command.*.accept`,
`stream.processes.top.publish` and `event.*.report`, and may grant the reading and withhold the commands.

Take it into an application with `yoke-compose add plugin https://github.com/yoke-project/yoke-plugin-processes@<tag>`.
Build it with `yoke-compose build`, and try it from `try/`.

Licensed under the Apache License 2.0.
