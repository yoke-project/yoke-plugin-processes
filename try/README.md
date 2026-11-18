# Trying processes

This directory is an application project that uses the Plugin in `..`: `yoke-compose init` made it and
`add plugin .. --yes` took the Plugin into it. Nothing here is the Plugin, and taking the Plugin into
another application never takes this directory.

| Path | What it is |
| --- | --- |
| `yoke.yaml` | the application: the unit `processes`, reading every second and protecting `sshd` and `systemd*`, and the channel `panel`, a local socket for one client |
| `ui/` | the panel: an interface client written with Slint and the Rust interface library. It shows the host's load and the busiest processes, live, by CPU or by memory; a process selected says whether a command may act on it, and is signalled or reniced from there. It reaches the Plugin through the contract alone and links none of its code |
| `follow/` | an interface client: it asks the unit's questions, follows its stream and its events, and prints each as one line |
| `run.sh` | runs the application on a local Core, grants what the Plugin declares, and opens the panel, or follows the unit with `--follow` |

```sh
./run.sh                        # the panel; closing it stops everything
./run.sh --read-only            # no command granted: the panel reads, and the Core refuses a signal
./run.sh --follow --seconds 10  # one line per answer, frame and event, in place of the panel
```

The commands act on the host's real processes, within what the account may do. To try them, start a
process of your own, `sleep 600 &`, and signal that one. With `--follow`, a command goes from another
terminal, as `run.sh` says:

    echo '{"pid":<pid>,"signal":"TERM"}' | YOKE_INSTANCE=<instance> yoke unit command processes processes.signal --input -
