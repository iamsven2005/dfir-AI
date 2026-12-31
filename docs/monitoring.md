# Live Monitoring

`dfir-ai monitor` tails growing endpoint logs, journals every capture
through a hash-chained journal, and optionally evaluates parsed
records in real time. Collected content is parsed and journaled —
never executed.

## Recording

```sh
dfir-ai monitor --record /var/log/audit/audit.log --journal ~/.dfir-ai/monitor
dfir-ai monitor --record /var/log/audit/audit.log /var/log/tetragon.jsonl \
  --journal ~/.dfir-ai/monitor --interval 2
```

- `--record <paths…>` — one or more growing log files. Inputs whose
  file name contains `audit` are treated as auditd (serial gap
  tracking); everything else is tailed generically.
- `--journal <dir>` — state directory: `journal.jsonl` (hash-chained),
  `status.json`, and one capture file per source.
- `--interval <secs>` — poll interval (default 2).
- `--from-end` — skip content already present at first open (default
  is to journal from the start).
- `--once` — one poll, then stop (useful for tests and cron).
- `--duration <secs>` — stop after this many seconds.

Rotation and truncation are handled by the tailer: a renamed-away
file is drained to its end before the new one is read from the
start; an in-place truncation restarts at offset 0 and is noted in
the source's status. Auditd serial gaps are counted per source
(`gaps`, `missing_seq` in `monitor status`); note that gap accounting
resets on each `--once` invocation, so cross-run gaps are only seen
when the file is re-read from the start.

## Detection

```sh
dfir-ai monitor --record /var/log/audit/audit.log --journal ~/.dfir-ai/monitor \
  --detect --alert alerts.jsonl
```

- `--detect` — evaluate parsed records with `detect::Live` plus the
  realtime field rules (reverse shell, `eslogger`, …). Findings are
  rendered to stdout and delivered to every `--alert` sink.
- `--alert <sink>` — repeatable. Sink forms:
  - a path — append JSON alert lines (e.g. `alerts.jsonl`)
  - `-` — stdout JSON lines
  - `http://host/path` — webhook (plain HTTP; `https://` needs TLS
    and is rejected explicitly)
  - `syslog://host:514` (UDP) or `syslog+tcp://host:514` (TCP)

## Status

```sh
dfir-ai monitor status --journal ~/.dfir-ai/monitor
```

Prints the source count, liveness, and per-source state, record
counts, gaps, and problems from `status.json`. With no `--journal`,
the default state directory `~/.dfir-ai/monitor` is used.

## auditd setup (Linux)

```sh
sudo apt-get install -y auditd
sudo systemctl start auditd
sudo tail -F /var/log/audit/audit.log   # or feed the file to --record
```

`audit.log` is root-only; run `dfir-ai monitor` as root or grant
read access. The monitor refuses a state directory that is a symlink
or not owned by the effective uid when run as root.

## Tetragon setup (Linux)

Tetragon emits JSON events; tail its output file (or a `docker logs`
redirect) with `--record` and `--detect`:

```sh
docker run --rm -v /var/log/tetragon:/var/log/tetragon \
  ghcr.io/cilium/tetragon:v1.3.0 tetragon --output-mode json
dfir-ai monitor --record /var/log/tetragon/tetragon.jsonl \
  --journal ~/.dfir-ai/monitor --detect --alert alerts.jsonl
```

## Legacy one-shot

```sh
dfir-ai monitor <file> <journal>
```

Journals new lines from a file into a hash-chained journal in a
single pass (the pre-`--record` behaviour, kept as an alias).
