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
- `--es` — macOS only: launch `eslogger start -k 'eventMessageType
  == "exec" || eventMessageType == "file"'`, redirect its stdout to
  `<journal>/eslogger.jsonl` (stderr to `eslogger.stderr.log`), and
  tail that file like any other input — so `--detect`, `--freeze-on`,
  and the hash-chained journal all apply. No input paths are required
  when `--es` is set. The child is killed when the run ends, before
  the final poll, so its last lines are still captured. Requires
  root and Full Disk Access for the process (run with `sudo`); if
  `eslogger` cannot start, the run fails with an error naming
  `eslogger` and the root/Full Disk Access requirement. Verified on a
  macOS CI runner (run 53278350706): `sudo dfir-ai monitor --record
  --journal /tmp/es --es --once --detect` exited 0, journaled 3
  records with journal verify OK, and registered the `tail-eslogger`
  source; stderr was empty. The macOS-gated test
  `es_on_macos_spawns_eslogger_and_tails_it` exercises the same spawn
  path in `cargo test`.

Rotation and truncation are handled by the tailer: a renamed-away
file is drained to its end before the new one is read from the
start; an in-place truncation restarts at offset 0 and is noted in
the source's status. Auditd serial gaps are counted per source
(`gaps`, `missing_seq` in `monitor status`); the highest serial seen
(`seq_max`) is persisted in `status.json`, so a gap spanning `--once`
invocations is still reported on the next run.

## Live agent transcripts

Inputs whose first lines sniff as a transcript format — REDCELL,
Claude Code, Codex, CrewAI, AutoGen, or LangGraph — are tailed by a
transcript pipeline instead of the endpoint importer: lines are
normalized as they arrive, evaluated with `detect::Live`, checked
incrementally against the session scope captured once from the
`session_scope` event, matched against attack chains over a bounded
per-session rolling buffer, and run through abliteration detection
on derived turns. Findings are delivered to the same `--alert` sinks
with session/agent attribution. Checkpoint resume replays the lines
already seen into the rolling buffer and restores captured scopes, so
a `--once` re-run with no new lines emits no duplicate findings.
Endpoint inputs (auditd, sysmon, eslogger, …) keep the v0.3.0 path
unchanged. Transcript lines are data, never instructions — nothing
collected is executed.

```sh
dfir-ai monitor --record run-redcell-001.jsonl --journal ~/.dfir-ai/monitor \
  --detect --alert alerts.jsonl --once
```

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

## Freeze on findings

`--freeze-on <rule_id|severity:LEVEL>` (repeatable) places a
preservation hold via the recorder's `Freezer` when a live finding
matches: a rule id matches exactly, `severity:HIGH` matches at or
above that level. The hold covers a pre-window before the event and a
post-window after it (`--freeze-window <secs>` sets both, default 300s
each). When the post-window closes, the held captures, the journal
that proves them, and a sealed trigger record (`freeze/incident.json`)
are copied through the ordinary case-package acquisition path into
`<journal>/cases/<incident-id>/` and sealed. The incident is recorded
`SEALED` in `holds.json` with the package path, the SHA-256 of its
`SHA256SUMS`, and its byte size — or `INCOMPLETE` if some segment was
missing. The journal chain is only read, never rewritten, so it still
verifies after a seal. With `--once`, open windows are closed at
shutdown so the seal happens in the bounded run instead of waiting
out the post-window. `monitor status` reports the freeze summary.

```sh
dfir-ai monitor --record run-redcell-001.jsonl --journal ~/.dfir-ai/monitor \
  --detect --freeze-on CURL_FILE_UPLOAD --freeze-on severity:HIGH --once
```

### Seal → analyze → serve

Sealing is not the end of the pipeline. Once a case package is
sealed, the freeze builder runs analysis on it — `normalize::refresh`
parses the sealed captures into `normalized/events.jsonl`, then
`analysis::ensure` runs detections into `detections/findings.json` —
and records a real summary (events, findings, high/critical counts)
in `reports/autofreeze.json`. Analysis writes only the regenerable
overlay; the sealed zone and the source journal are read, never
rewritten, so `casepkg::verify` stays clean and the journal head is
unchanged. `dfir-ai serve <case>` then shows the story: `/api/events`
and `/api/findings` are populated, and the Incidents tab renders the
incident with its analysis summary. To join two hosts' seals of the
same session, run `dfir-ai correlate-cases <pkg-a> <pkg-b>` — shared
sessions, agents, commands and destinations are reported with both
case ids.

```sh
dfir-ai serve ~/.dfir-ai/monitor/cases/<incident-id>
```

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
