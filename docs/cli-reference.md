# CLI Reference

All commands are invoked as `dfir-ai <command> [args]`. The binary is
built from `crates/cli` (`cargo build --release -p dfir-ai-cli`).
`dfir-ai help` (or `--help` / `-h`, or no arguments) prints the usage
text; `dfir-ai version` (or `--version` / `-v`) prints the version.
Unknown commands exit with status 2; missing required arguments also exit
with status 2.

Transcript inputs are JSONL files with one turn per line, each an object
with `prompt` and `response` fields (plus optional `model_id` and
`timestamp`). Event inputs are JSON arrays of event objects. Package
inputs are `.dfirai` directories created by `case` or `run`.

## Evidence collection & analysis

### `collect <path>`
Hash one evidence file and print its metadata as JSON.

```sh
dfir-ai collect /var/log/agent/session.jsonl
```

### `collect --product <id> [--path <root>] --out <pkg>`
Collect a whole product's manifest into a sealed case package:
`products::manifest_all_platforms` expands the product's collector
manifest against `--path` (default `$HOME`), `collector::run` walks it,
and a `casepkg::Builder` ingests each file and seals the package.
Products include `claude-code`, `codex-cli`, `crewai`, `autogen`,
`langgraph`, and the tier-2/3 set. Verify with `dfir-ai verify <pkg>`.

```sh
dfir-ai collect --product crewai --path ~/triage --out crewai.dfirai
```

### `scan <transcript.jsonl>`
Run abliteration detection over a transcript; print turn count and each
finding in debug format.

```sh
dfir-ai scan transcript.jsonl
```

### `detect <transcript.jsonl>`
Same analysis as `scan`, but prints only the turn/finding counts.

```sh
dfir-ai detect transcript.jsonl
```

### `analyze <transcript.jsonl>`
Run abliteration detection and print the full analysis result as JSON.

```sh
dfir-ai analyze transcript.jsonl
```

### `run <pkg> <transcript>`
Create a package, add the transcript as an artifact, then analyze it.

```sh
dfir-ai run case.dfirai transcript.jsonl
```

### `case <pkg> <case-id>`
Create a new evidence package with the given case id.

```sh
dfir-ai case case.dfirai CASE-2026-001
```

### `verify <package>`
Verify a sealed `.dfirai` package; prints the number of manifest records
verified.

```sh
dfir-ai verify case.dfirai
```

### `verify-crate <pkg>`
Verify a package via the `verify` crate; prints the record count.

```sh
dfir-ai verify-crate case.dfirai
```

### `inspect <pkg>`
Print `case.json`, the detected format version, the manifest record count,
and the overlay directory.

```sh
dfir-ai inspect case.dfirai
```

### `investigate <pkg>`
Verify the package and list its manifest records (sha256, size, source).

```sh
dfir-ai investigate case.dfirai
```

### `open <pkg>` / `import <pkg>`
Verify the package and print how many records it contains.

```sh
dfir-ai open case.dfirai
```

### `compact <pkg>`
Verify the package and report its record count (dedup by sha256).

```sh
dfir-ai compact case.dfirai
```

### `index <pkg>`
Build an evidence index from the package's manifest records and print
it as JSON.

```sh
dfir-ai index case.dfirai
```

### `export <pkg> <json|csv>`
Export manifest records. `csv` prints CSV; any other value prints JSON.

```sh
dfir-ai export case.dfirai csv
```

### `unpack <pkg>`
Unpack a package; prints how many files were unpacked.

```sh
dfir-ai unpack case.dfirai
```

### `store <dir> [put <file>]`
Content-addressed blob store. With no subcommand, prints the blob
count; with `put <file>`, stores the file and prints its hash.

```sh
dfir-ai store ./blobs
dfir-ai store ./blobs put evidence.bin
```

### `custody <pkg> <actor> <action> <artifact>`
Append a chain-of-custody record to a package.

```sh
dfir-ai custody case.dfirai analyst-1 collected transcript.jsonl
```

### `proof <finding-id> <claim>`
Build a proof capsule for a finding and print it as JSON.

```sh
dfir-ai proof finding-1 "reverse shell observed"
```

### `receipt <receipt.json> <expected-digest>`
Verify a receipt against the expected digest; prints `valid: true/false`.
The digest argument defaults to empty if omitted.

```sh
dfir-ai receipt receipt.json 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
```

### `notes <author> <text>`
Create a case note and print it as JSON.

```sh
dfir-ai notes analyst-1 "suspect session identified"
```

### `artmemo <artifact-id> <note>`
Add a memo to an artifact and print it as JSON.

```sh
dfir-ai artememo artifact-1 "contains reverse shell"
```

### `schema <event.json>`
Validate an event JSON file against the schema; prints `valid`.

```sh
dfir-ai schema event.json
```

### `version-crate`
Print the version string from the `version` crate.

```sh
dfir-ai version-crate
```

## Detection & rules

### `rules list`
List built-in plus embedded-pack detection rules (id, severity, title)
and the total count. This is the only `rules` subcommand. The total
(2,664 at last check) is the 6 built-ins from `detect` plus 2,658 pack
rules (starter 4 + community 93 + ThreatDefence network 1,941 + Sigma
409 + YARA 211).

```sh
dfir-ai rules list
```

### `chains <events.json>`
Match toxic-combination chains over an events JSON array; prints each
matched chain id, severity, and event ids.

```sh
dfir-ai chains events.json
```

### `detect` / `scan` / `analyze`
See above — these run the abliteration detector over transcripts.

### `explain <rule-id>`
Show a rule's id, severity, title, and MITRE ATLAS/ATT&CK mapping.

```sh
dfir-ai explain reverse-shell
```

### `mitre <rule-id>`
Print the MITRE mapping for a rule id as JSON.

```sh
dfir-ai mitre reverse-shell
```

### `catalog`
List the detection catalog (id, severity, title).

```sh
dfir-ai catalog
```

### `packs`
Print counts of rules, chains, and products.

```sh
dfir-ai packs
```

### `update-packs`
Print the rule count and the pack names (starter, community,
threatdefence-network, threatdefence-sigma, threatdefence-yara).

```sh
dfir-ai update-packs
```

### `rulepack <pack.json>`
Validate a rule pack file and print it as JSON.

```sh
dfir-ai rulepack pack.json
```

### `productpack <pack.json>`
Parse a product pack file and print it as JSON.

```sh
dfir-ai productpack pack.json
```

### `supportpkg <case-id> <files.json>`
Build a support package for a case from a JSON array of file names;
prints the result as JSON.

```sh
dfir-ai supportpkg CASE-2026-001 files.json
```

### `ioc <file>`
Parse indicators of compromise from a file; prints kind, value, source.

```sh
dfir-ai ioc iocs.txt
```

### `secretpat <file>`
Scan a file for secrets; prints kind and value for each match.

```sh
dfir-ai secretpat config.json
```

### `shellshape <file>`
Shape a shell command file and print the result as JSON.

```sh
dfir-ai shellshape command.txt
```

### `toolargs <input.json>`
Print the primary argument extracted from a tool-input JSON file.

```sh
dfir-ai toolargs input.json
```

### `fingerprint <file>`
Print the fingerprint of a file.

```sh
dfir-ai fingerprint evidence.bin
```

### `integrity <file> <expected-sha256>`
Verify a file's SHA-256 against the expected value; prints `ok: true/false`.

```sh
dfir-ai integrity evidence.bin 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
```

### `yarasub <template> <values.json>`
Substitute values from a JSON object into a YARA template and print the
result.

```sh
dfir-ai yarasub rule.yar values.json
```

### `realtime <log>`
Run per-line realtime detection over a log file; prints rule id and
severity for each finding.

```sh
dfir-ai realtime endpoint.log
```

### `live`
Print the volatile-evidence collection order.

```sh
dfir-ai live
```

### `monitor --record <paths…> --journal <dir> [--detect] [--alert <sink>…] [--freeze-on <rule_id|severity:LEVEL>…] [--freeze-window <secs>] [--es]`
Tail growing log files, journal captures through the hash-chained
journal, and (with `--detect`) evaluate parsed endpoint records and
deliver findings to sinks. With `--es` (macOS only) the recorder
launches `eslogger` itself and tails its stdout, so no input path is
required; see [docs/monitoring.md](monitoring.md#recording). Inputs that sniff as agent transcripts
(REDCELL, Claude Code, Codex, CrewAI, AutoGen, LangGraph) are
normalized and evaluated incrementally instead — see
[docs/monitoring.md](monitoring.md#live-agent-transcripts). With
`--freeze-on`, matching findings place a preservation hold
(`holds.json`); `severity:HIGH` matches at or above HIGH. When the
post-window closes the hold seals into a verifiable case package
under `<journal>/cases/`; `--freeze-window` sets the pre/post window
(default 300s) and `--once` closes open windows at shutdown so the
seal happens in the bounded run. Sealing runs analysis on the sealed
package (normalize + detections into the regenerable overlay), so
`serve` shows real events and findings for the incident.

```sh
dfir-ai monitor --record /var/log/audit/audit.log --journal ~/.dfir-ai/monitor \
  --detect --alert alerts.jsonl --once
```

### `monitor status [--journal <dir>]`
Report recorder health: per-source state, record counts, auditd
serial gaps, and problems, from `status.json`.

```sh
dfir-ai monitor status --journal ~/.dfir-ai/monitor
```

### `monitor <file> <journal>` (legacy)
Journal new lines from a file into a hash-chained journal (one-shot).

```sh
dfir-ai monitor /var/log/agent.log journal.jsonl
```

### `journal-verify <journal>`
Verify a journal's hash chain; prints record count and last hash.

```sh
dfir-ai journal-verify journal.jsonl
```

### `journal <journal.jsonl>`
Verify a hash chain (via `hashchain`); prints record count and last hash.

```sh
dfir-ai journal journal.jsonl
```

### `watch <dir>`
Poll a directory once and report how many new files were found.

```sh
dfir-ai watch ./incoming
```

### `recorder <dir> <source> <line>`
Capture one line from a source into a directory; prints the captured
path.

```sh
dfir-ai recorder ./captures agent-1 "ls -la"
```

### `progress [total]`
Run a progress counter for `total` stages (defaults to 0), printing a
`[n/total] stage` line per stage, then `done: <stage>/<total>`.

```sh
dfir-ai progress 10
```

## Transcripts, timelines & correlation

### `normalize <file> <format>`
Normalize a transcript. `format` is one of `claude`, `codex`, `cline`,
`roo`, or `jsonl`. Any other value falls back to generic JSONL line
normalization rather than erroring. Prints normalized events as JSON.

```sh
dfir-ai normalize session.jsonl claude
```

### `timeline <events.json>`
Reconstruct a sorted incident timeline from an events JSON array and
print it as JSON.

```sh
dfir-ai timeline events.json
```

### `reconstruct <id> <events.json>`
Reconstruct an incident with the given id from an events JSON array.

```sh
dfir-ai reconstruct INC-001 events.json
```

### `replay <events.json>`
Replay events in order, printing index, id, type, tool, and command.

```sh
dfir-ai replay events.json
```

### `correlate <events> <endpoint>`
Correlate agent events with endpoint events; prints the correlation as
JSON.

```sh
dfir-ai correlate events.json endpoint.json
```

### `correlate-cases <cases.json> | correlate-cases <pkg> <pkg> …`
Find events shared across cases; prints the result as JSON. The
single-file form takes a `CaseSummary` list. The package form
verifies each sealed case package and reports what they share —
sessions, agents, tool calls, destinations, commands, files and
secret fingerprints — with both case ids. Sealing runs analysis on
each package, so the join reads real `normalized/events.jsonl`
content; two hosts sealing the same session join on
`session run-redcell-001` (see
[docs/monitoring.md](monitoring.md#seal--analyze--serve)).

```sh
dfir-ai correlate-cases cases.json
dfir-ai correlate-cases ~/.dfir-ai/monitor/cases/inc-1 ~/.dfir-ai/monitor/cases/inc-2
```

### `lineage <agent> <tool> <destination>`
Build a human → agent → tool → destination graph and print it as JSON.

```sh
dfir-ai lineage agent-1 shell 10.0.0.5
```

### `endpoint <log>`
Parse endpoint telemetry from a log file and print events as JSON.

```sh
dfir-ai endpoint endpoint.log
```

### `witness <claims> <endpoint>`
Corroborate claims against endpoint evidence; prints the witness result
as JSON. Both inputs are JSON arrays of strings.

```sh
dfir-ai witness claims.json endpoint.json
```

### `gaps [collected ...]`
Report evidence gaps for the given collected items (zero or more
arguments).

```sh
dfir-ai gaps transcript.jsonl endpoint.log
```

### `baseline create <dir>` / `baseline check <baseline.json> <dir>`
Create a known-good config baseline, or check a directory against a
saved baseline and print drift.

```sh
dfir-ai baseline create ./config
dfir-ai baseline check baseline.json ./config
```

### `diff <file-a> <file-b>`
Line-set diff: prints `-` lines only in the first file and `+` lines only
in the second.

```sh
dfir-ai diff before.txt after.txt
```

### `benchmark <expected> <found>`
Score precision/recall for expected vs. found event id lists (JSON
arrays of strings).

```sh
dfir-ai benchmark expected.json found.json
```

### `simulate`
List available incident scenarios.

```sh
dfir-ai simulate
```

### `selfcheck [root]`
Run collector-core invariant checks (root defaults to `.`); prints
`ok`/`FAIL` per check.

```sh
dfir-ai selfcheck
```

### `repro <expected> <actual>`
Reproduce/compare expected vs. actual output; prints the result as JSON.

```sh
dfir-ai repro expected.txt actual.txt
```

### `mitigate [findings ...]`
Plan guardrails for the given finding strings (zero or more).

```sh
dfir-ai mitigate "hook installed" "mcp server unpinned"
```

### `guard`
Print the default guardrail plan.

```sh
dfir-ai guard
```

### `gentle [findings ...]`
Summarize findings (zero or more arguments).

```sh
dfir-ai gentle "reverse shell"
```

## Host, products & environment

### `products`
List known AI agent products (id and name).

```sh
dfir-ai products
```

### `detect-products [home]`
Detect installed products without executing anything. `home` defaults
to `$HOME` (or `.` if unset).

```sh
dfir-ai detect-products
```

### `agentcli`
List known agent CLIs (name, binary, config dir).

```sh
dfir-ai agentcli
```

### `accounts <path> <product>`
Print the account key for a path and product.

```sh
dfir-ai accounts ~/.claude codex-cli
```

### `envhint`
Print environment hints.

```sh
dfir-ai envhint
```

### `hostpersist`
List known persistence locations (kind and path).

```sh
dfir-ai hostpersist
```

### `macoshost [home]`
Collect macOS host information; `home` defaults to `$HOME` (or `.`).

```sh
dfir-ai macoshost
```

### `scan-repo <dir>`
Walk a directory looking for hooks and MCP config (files named
`hook*`, `.mcp.json`, `settings.json`, or containing `mcpServers`).

```sh
dfir-ai scan-repo ./repo
```

### `hunt <dir> [ioc ...]`
Search files under a directory for IOC strings. With no IOCs, defaults
to `s1ngularity`, `Shai-Hulud`, `keyv`, `SANDWORM_MODE`, `postmark-mcp`.

```sh
dfir-ai hunt ./repo reverse-shell
```

### `extensions <dir>`
List `.vsix` and `.extension` files under a directory.

```sh
dfir-ai extensions ./repo
```

### `supply-chain <package.json>`
Inventory and audit `package.json` dependencies; prints component count
and findings.

```sh
dfir-ai supply-chain package.json
```

### `mcp <config.json>`
Audit MCP servers in a config file; prints server count and findings.

```sh
dfir-ai mcp .mcp.json
```

### `provenance <tool> <input.json>`
Extract the write target from a tool input; prints `path via method`
or `no write target`.

```sh
dfir-ai provenance write input.json
```

### `corpus <case.json>`
Load a case from a JSON file and print it.

```sh
dfir-ai corpus case.json
```

### `extinv <source> <items.json>`
Build an extension inventory from a source and a JSON array of items.

```sh
dfir-ai extinv npm items.json
```

### `accountability <pkg> [--format json|markdown]`
Build the attribution report for a sealed case package: every
consequential action with its verdict (`operator_prompt` /
`injected_tool_result` / `subagent` / `unknown`), plus a header whose
`generated_utc`, `seal_digest`, `signed`, `signature_valid` and
`anchored` fields are derived from the package's `SHA256SUMS`,
`SEAL.sig` and the anchor log. The legacy `accountability <by>
<basis>` form still creates a single authorization record.

```sh
dfir-ai accountability ./case.dfirai --format markdown
```

### `accountability <by> <basis>`
Create an authorization record and print it as JSON.

```sh
dfir-ai accountability analyst-1 "incident INC-001"
```

## Disk images, sealing & crypto

### `image <path>`
Identify a disk image and list its GPT partitions.

```sh
dfir-ai image disk.img
```

### `keygen <priv> <pub>`
Generate an Ed25519 keypair.

```sh
dfir-ai keygen private.key public.key
```

### `sign <pkg> <key>`
Sign a package's `SHA256SUMS`.

```sh
dfir-ai sign case.dfirai private.key
```

### `seal-verify <pkg> [pubkey]`
Verify a package seal; prints `present` and `valid` (and a reason, if
any).

```sh
dfir-ai seal-verify case.dfirai public.key
```

### `encrypt <input> <output> [passphrase]`
Encrypt a file. The passphrase defaults to `dfir-ai`.

```sh
dfir-ai encrypt evidence.bin evidence.enc
```

### `decrypt <input> <output> [passphrase]`
Decrypt a file. The passphrase defaults to `dfir-ai`.

```sh
dfir-ai decrypt evidence.enc evidence.bin
```

### `decode [file|-]`
Decode a base64 or hex payload. With no argument or `-`, reads stdin.

```sh
dfir-ai decode payload.txt
echo "aGVsbG8=" | dfir-ai decode -
```

### `decode-payload <file>`
Decode a payload file and print the result.

```sh
dfir-ai decode-payload payload.txt
```

### `redact <file>`
Redact a file and print the result.

```sh
dfir-ai redact config.json
```

### `sanitize <file>`
Sanitize a file for terminal output and print the result.

```sh
dfir-ai sanitize log.txt
```

### `serve <pkg> [addr]`
Serve a package's HTML report over HTTP. `addr` defaults to
`127.0.0.1:8080`. The UI has tabs for events, findings, incidents,
and more; the **Incidents** tab lists preserved freeze incidents
from `/api/incidents`, each carrying the seal-time analysis summary
(events, findings, high/critical counts) written by the freeze
builder. Sealed packages are analyzed on seal, so `/api/events`
and `/api/findings` are populated without a separate analysis step.

```sh
dfir-ai serve case.dfirai
```

## Reporting

### `report <transcript.jsonl> [--format json|csv|stix|ocsf|sarif|html]`
Render abliteration findings in the requested format (default `json`).

```sh
dfir-ai report transcript.jsonl --format stix
```

## Notes

- `scan` and `detect` both run `analyze_transcripts`; `scan` prints
  each finding in debug format, `detect` prints only counts.
- `analyze` and `run` call `analyze_transcripts` (abliteration detection
  only); `analyze` prints the full `AnalysisResult` JSON, including
  `abliteration_findings`. The library's `analyze_full` /
  `analyze_events` are not wired into any subcommand yet.
- `timeline` takes only `<events.json>`; `reconstruct` takes
  `<id> <events.json>`. (`--help` groups them as
  `timeline|reconstruct <id> <events.json>`.)
- `export` treats any format other than `csv` as JSON.
- `store` only acts on the `put` subcommand; any other second argument
  prints the blob count. `store <dir> put` with no file prints nothing.
- `detect-products` and `macoshost` default `home` to `$HOME` (or `.`
  if unset); on Windows `HOME` is usually unset, so they use `.`
  (`USERPROFILE` is not consulted).
