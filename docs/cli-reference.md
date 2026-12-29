# CLI Reference

All commands are invoked as `agentdfir <command> [args]`. The binary is
built from `crates/cli` (`cargo build --release -p agentdfir-cli`).
`agentdfir help` (or `--help` / `-h`, or no arguments) prints the usage
text; `agentdfir version` (or `--version` / `-v`) prints the version.
Unknown commands exit with status 2; missing required arguments also exit
with status 2.

Transcript inputs are JSONL files with one turn per line, each an object
with `prompt` and `response` fields (plus optional `model_id` and
`timestamp`). Event inputs are JSON arrays of event objects. Package
inputs are `.adfir` directories created by `case` or `run`.

## Evidence collection & analysis

### `collect <path>`
Hash one evidence file and print its metadata as JSON.

```sh
agentdfir collect /var/log/agent/session.jsonl
```

### `scan <transcript.jsonl>`
Run abliteration detection over a transcript; print turn count and each
finding in debug format.

```sh
agentdfir scan transcript.jsonl
```

### `detect <transcript.jsonl>`
Same analysis as `scan`, but prints only the turn/finding counts.

```sh
agentdfir detect transcript.jsonl
```

### `analyze <transcript.jsonl>`
Run abliteration detection and print the full analysis result as JSON.

```sh
agentdfir analyze transcript.jsonl
```

### `run <pkg> <transcript>`
Create a package, add the transcript as an artifact, then analyze it.

```sh
agentdfir run case.adfir transcript.jsonl
```

### `case <pkg> <case-id>`
Create a new evidence package with the given case id.

```sh
agentdfir case case.adfir CASE-2026-001
```

### `verify <package>`
Verify a sealed `.adfir` package; prints the number of manifest records
verified.

```sh
agentdfir verify case.adfir
```

### `verify-crate <pkg>`
Verify a package via the `verify` crate; prints the record count.

```sh
agentdfir verify-crate case.adfir
```

### `inspect <pkg>`
Print `case.json`, the detected format version, the manifest record count,
and the overlay directory.

```sh
agentdfir inspect case.adfir
```

### `investigate <pkg>`
Verify the package and list its manifest records (sha256, size, source).

```sh
agentdfir investigate case.adfir
```

### `open <pkg>` / `import <pkg>`
Verify the package and print how many records it contains.

```sh
agentdfir open case.adfir
```

### `compact <pkg>`
Verify the package and report its record count (dedup by sha256).

```sh
agentdfir compact case.adfir
```

### `index <pkg>`
Build an evidence index from the package's manifest records and print
it as JSON.

```sh
agentdfir index case.adfir
```

### `export <pkg> <json|csv>`
Export manifest records. `csv` prints CSV; any other value prints JSON.

```sh
agentdfir export case.adfir csv
```

### `unpack <pkg>`
Unpack a package; prints how many files were unpacked.

```sh
agentdfir unpack case.adfir
```

### `store <dir> [put <file>]`
Content-addressed blob store. With no subcommand, prints the blob
count; with `put <file>`, stores the file and prints its hash.

```sh
agentdfir store ./blobs
agentdfir store ./blobs put evidence.bin
```

### `custody <pkg> <actor> <action> <artifact>`
Append a chain-of-custody record to a package.

```sh
agentdfir custody case.adfir analyst-1 collected transcript.jsonl
```

### `proof <finding-id> <claim>`
Build a proof capsule for a finding and print it as JSON.

```sh
agentdfir proof finding-1 "reverse shell observed"
```

### `receipt <receipt.json> <expected-digest>`
Verify a receipt against the expected digest; prints `valid: true/false`.
The digest argument defaults to empty if omitted.

```sh
agentdfir receipt receipt.json 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
```

### `notes <author> <text>`
Create a case note and print it as JSON.

```sh
agentdfir notes analyst-1 "suspect session identified"
```

### `artmemo <artifact-id> <note>`
Add a memo to an artifact and print it as JSON.

```sh
agentdfir artememo artifact-1 "contains reverse shell"
```

### `schema <event.json>`
Validate an event JSON file against the schema; prints `valid`.

```sh
agentdfir schema event.json
```

### `version-crate`
Print the version string from the `version` crate.

```sh
agentdfir version-crate
```

## Detection & rules

### `rules list`
List built-in plus embedded-pack detection rules (id, severity, title)
and the total count. This is the only `rules` subcommand. The total
(2,664 at last check) is the 6 built-ins from `detect` plus 2,658 pack
rules (starter 4 + community 93 + ThreatDefence network 1,941 + Sigma
409 + YARA 211).

```sh
agentdfir rules list
```

### `chains <events.json>`
Match toxic-combination chains over an events JSON array; prints each
matched chain id, severity, and event ids.

```sh
agentdfir chains events.json
```

### `detect` / `scan` / `analyze`
See above — these run the abliteration detector over transcripts.

### `explain <rule-id>`
Show a rule's id, severity, title, and MITRE ATLAS/ATT&CK mapping.

```sh
agentdfir explain reverse-shell
```

### `mitre <rule-id>`
Print the MITRE mapping for a rule id as JSON.

```sh
agentdfir mitre reverse-shell
```

### `catalog`
List the detection catalog (id, severity, title).

```sh
agentdfir catalog
```

### `packs`
Print counts of rules, chains, and products.

```sh
agentdfir packs
```

### `update-packs`
Print the rule count and the pack names (starter, community,
threatdefence-network, threatdefence-sigma, threatdefence-yara).

```sh
agentdfir update-packs
```

### `rulepack <pack.json>`
Validate a rule pack file and print it as JSON.

```sh
agentdfir rulepack pack.json
```

### `productpack <pack.json>`
Parse a product pack file and print it as JSON.

```sh
agentdfir productpack pack.json
```

### `supportpkg <case-id> <files.json>`
Build a support package for a case from a JSON array of file names;
prints the result as JSON.

```sh
agentdfir supportpkg CASE-2026-001 files.json
```

### `ioc <file>`
Parse indicators of compromise from a file; prints kind, value, source.

```sh
agentdfir ioc iocs.txt
```

### `secretpat <file>`
Scan a file for secrets; prints kind and value for each match.

```sh
agentdfir secretpat config.json
```

### `shellshape <file>`
Shape a shell command file and print the result as JSON.

```sh
agentdfir shellshape command.txt
```

### `toolargs <input.json>`
Print the primary argument extracted from a tool-input JSON file.

```sh
agentdfir toolargs input.json
```

### `fingerprint <file>`
Print the fingerprint of a file.

```sh
agentdfir fingerprint evidence.bin
```

### `integrity <file> <expected-sha256>`
Verify a file's SHA-256 against the expected value; prints `ok: true/false`.

```sh
agentdfir integrity evidence.bin 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
```

### `yarasub <template> <values.json>`
Substitute values from a JSON object into a YARA template and print the
result.

```sh
agentdfir yarasub rule.yar values.json
```

### `realtime <log>`
Run per-line realtime detection over a log file; prints rule id and
severity for each finding.

```sh
agentdfir realtime endpoint.log
```

### `live`
Print the volatile-evidence collection order.

```sh
agentdfir live
```

### `monitor <file> <journal>`
Journal new lines from a file into a hash-chained journal.

```sh
agentdfir monitor /var/log/agent.log journal.jsonl
```

### `journal-verify <journal>`
Verify a journal's hash chain; prints record count and last hash.

```sh
agentdfir journal-verify journal.jsonl
```

### `journal <journal.jsonl>`
Verify a hash chain (via `hashchain`); prints record count and last hash.

```sh
agentdfir journal journal.jsonl
```

### `watch <dir>`
Poll a directory once and report how many new files were found.

```sh
agentdfir watch ./incoming
```

### `recorder <dir> <source> <line>`
Capture one line from a source into a directory; prints the captured
path.

```sh
agentdfir recorder ./captures agent-1 "ls -la"
```

### `progress [total]`
Run a progress counter for `total` stages (defaults to 0), printing a
`[n/total] stage` line per stage, then `done: <stage>/<total>`.

```sh
agentdfir progress 10
```

## Transcripts, timelines & correlation

### `normalize <file> <format>`
Normalize a transcript. `format` is one of `claude`, `codex`, `cline`,
`roo`, or `jsonl`. Any other value falls back to generic JSONL line
normalization rather than erroring. Prints normalized events as JSON.

```sh
agentdfir normalize session.jsonl claude
```

### `timeline <events.json>`
Reconstruct a sorted incident timeline from an events JSON array and
print it as JSON.

```sh
agentdfir timeline events.json
```

### `reconstruct <id> <events.json>`
Reconstruct an incident with the given id from an events JSON array.

```sh
agentdfir reconstruct INC-001 events.json
```

### `replay <events.json>`
Replay events in order, printing index, id, type, tool, and command.

```sh
agentdfir replay events.json
```

### `correlate <events> <endpoint>`
Correlate agent events with endpoint events; prints the correlation as
JSON.

```sh
agentdfir correlate events.json endpoint.json
```

### `correlate-cases <cases.json>`
Find events shared across cases; prints the result as JSON.

```sh
agentdfir correlate-cases cases.json
```

### `lineage <agent> <tool> <destination>`
Build a human → agent → tool → destination graph and print it as JSON.

```sh
agentdfir lineage agent-1 shell 10.0.0.5
```

### `endpoint <log>`
Parse endpoint telemetry from a log file and print events as JSON.

```sh
agentdfir endpoint endpoint.log
```

### `witness <claims> <endpoint>`
Corroborate claims against endpoint evidence; prints the witness result
as JSON. Both inputs are JSON arrays of strings.

```sh
agentdfir witness claims.json endpoint.json
```

### `gaps [collected ...]`
Report evidence gaps for the given collected items (zero or more
arguments).

```sh
agentdfir gaps transcript.jsonl endpoint.log
```

### `baseline create <dir>` / `baseline check <baseline.json> <dir>`
Create a known-good config baseline, or check a directory against a
saved baseline and print drift.

```sh
agentdfir baseline create ./config
agentdfir baseline check baseline.json ./config
```

### `diff <file-a> <file-b>`
Line-set diff: prints `-` lines only in the first file and `+` lines only
in the second.

```sh
agentdfir diff before.txt after.txt
```

### `benchmark <expected> <found>`
Score precision/recall for expected vs. found event id lists (JSON
arrays of strings).

```sh
agentdfir benchmark expected.json found.json
```

### `simulate`
List available incident scenarios.

```sh
agentdfir simulate
```

### `selfcheck [root]`
Run collector-core invariant checks (root defaults to `.`); prints
`ok`/`FAIL` per check.

```sh
agentdfir selfcheck
```

### `repro <expected> <actual>`
Reproduce/compare expected vs. actual output; prints the result as JSON.

```sh
agentdfir repro expected.txt actual.txt
```

### `mitigate [findings ...]`
Plan guardrails for the given finding strings (zero or more).

```sh
agentdfir mitigate "hook installed" "mcp server unpinned"
```

### `guard`
Print the default guardrail plan.

```sh
agentdfir guard
```

### `gentle [findings ...]`
Summarize findings (zero or more arguments).

```sh
agentdfir gentle "reverse shell"
```

## Host, products & environment

### `products`
List known AI agent products (id and name).

```sh
agentdfir products
```

### `detect-products [home]`
Detect installed products without executing anything. `home` defaults
to `$HOME` (or `.` if unset).

```sh
agentdfir detect-products
```

### `agentcli`
List known agent CLIs (name, binary, config dir).

```sh
agentdfir agentcli
```

### `accounts <path> <product>`
Print the account key for a path and product.

```sh
agentdfir accounts ~/.claude codex-cli
```

### `envhint`
Print environment hints.

```sh
agentdfir envhint
```

### `hostpersist`
List known persistence locations (kind and path).

```sh
agentdfir hostpersist
```

### `macoshost [home]`
Collect macOS host information; `home` defaults to `$HOME` (or `.`).

```sh
agentdfir macoshost
```

### `scan-repo <dir>`
Walk a directory looking for hooks and MCP config (files named
`hook*`, `.mcp.json`, `settings.json`, or containing `mcpServers`).

```sh
agentdfir scan-repo ./repo
```

### `hunt <dir> [ioc ...]`
Search files under a directory for IOC strings. With no IOCs, defaults
to `s1ngularity`, `Shai-Hulud`, `keyv`, `SANDWORM_MODE`, `postmark-mcp`.

```sh
agentdfir hunt ./repo reverse-shell
```

### `extensions <dir>`
List `.vsix` and `.extension` files under a directory.

```sh
agentdfir extensions ./repo
```

### `supply-chain <package.json>`
Inventory and audit `package.json` dependencies; prints component count
and findings.

```sh
agentdfir supply-chain package.json
```

### `mcp <config.json>`
Audit MCP servers in a config file; prints server count and findings.

```sh
agentdfir mcp .mcp.json
```

### `provenance <tool> <input.json>`
Extract the write target from a tool input; prints `path via method`
or `no write target`.

```sh
agentdfir provenance write input.json
```

### `corpus <case.json>`
Load a case from a JSON file and print it.

```sh
agentdfir corpus case.json
```

### `extinv <source> <items.json>`
Build an extension inventory from a source and a JSON array of items.

```sh
agentdfir extinv npm items.json
```

### `accountability <by> <basis>`
Create an authorization record and print it as JSON.

```sh
agentdfir accountability analyst-1 "incident INC-001"
```

## Disk images, sealing & crypto

### `image <path>`
Identify a disk image and list its GPT partitions.

```sh
agentdfir image disk.img
```

### `keygen <priv> <pub>`
Generate an Ed25519 keypair.

```sh
agentdfir keygen private.key public.key
```

### `sign <pkg> <key>`
Sign a package's `SHA256SUMS`.

```sh
agentdfir sign case.adfir private.key
```

### `seal-verify <pkg> [pubkey]`
Verify a package seal; prints `present` and `valid` (and a reason, if
any).

```sh
agentdfir seal-verify case.adfir public.key
```

### `encrypt <input> <output> [passphrase]`
Encrypt a file. The passphrase defaults to `agentdfir`.

```sh
agentdfir encrypt evidence.bin evidence.enc
```

### `decrypt <input> <output> [passphrase]`
Decrypt a file. The passphrase defaults to `agentdfir`.

```sh
agentdfir decrypt evidence.enc evidence.bin
```

### `decode [file|-]`
Decode a base64 or hex payload. With no argument or `-`, reads stdin.

```sh
agentdfir decode payload.txt
echo "aGVsbG8=" | agentdfir decode -
```

### `decode-payload <file>`
Decode a payload file and print the result.

```sh
agentdfir decode-payload payload.txt
```

### `redact <file>`
Redact a file and print the result.

```sh
agentdfir redact config.json
```

### `sanitize <file>`
Sanitize a file for terminal output and print the result.

```sh
agentdfir sanitize log.txt
```

### `serve <pkg> [addr]`
Serve a package's HTML report over HTTP. `addr` defaults to
`127.0.0.1:8080`.

```sh
agentdfir serve case.adfir
```

## Reporting

### `report <transcript.jsonl> [--format json|csv|stix|ocsf|sarif|html]`
Render abliteration findings in the requested format (default `json`).

```sh
agentdfir report transcript.jsonl --format stix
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
