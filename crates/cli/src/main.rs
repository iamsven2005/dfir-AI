use std::env;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use dfir_ai_abliteration_detector::{AbliterationFinding, AbliterationSignature};
use dfir_ai_casepkg::verify_package;
use dfir_ai_chain::{builtin_chains, match_chains};
use dfir_ai_collector::collect_file;
use dfir_ai_detect::{builtin_rules, detect_events, Finding, Severity};
use dfir_ai_diskimage::{identify, read_gpt_partitions};
use dfir_ai_encrypt::{decrypt_file, encrypt_file};
use dfir_ai_monitor::{append_event, verify_journal};
use dfir_ai_products::detect_all;
use dfir_ai_report::{render, ReportFormat};
use dfir_ai_rules::builtin_rules as pack_rules;
use dfir_ai_seal::{generate_key, sign, verify};

fn print_usage() {
    println!(
        "dfir-ai {} — Rust conversion of dfir-AI\n\n\
         Commands:\n  \
         collect <path>                 hash one evidence file\n  \
         collect --product <id> [--path <root>] --out <pkg>  sealed package from a product manifest\n  \
         scan <transcript.jsonl>       abliteration detection\n  \
         detect <transcript.jsonl>    analyze transcripts\n  \
         analyze <transcript.jsonl>   JSON analysis result\n  \
         verify <package>              verify a sealed .dfirai package\n  \
         report <transcript.jsonl> [--format json|csv|stix|ocsf|sarif|html]\n  \
         decode [file|-]               decode base64 or hex payload\n  \
         scan-repo <dir>               look for hooks / MCP config\n  \
         hunt <dir> [ioc ...]          search files for incident IOCs\n  \
         products                      list known AI agent products\n  \
         detect-products [home]        detect installed products (no execution)\n  \
         rules list                    list built-in + pack detection rules\n  \
         chains <events.json>          match toxic-combination chains\n  \
         keygen <priv> <pub>          generate Ed25519 keypair\n  \
         sign <pkg> <key>              sign package SHA256SUMS\n  \
         seal-verify <pkg> [pubkey]    verify package seal\n  \
         image <path>                  identify disk image + GPT partitions\n  \
         serve <pkg> [addr]           serve package HTML on 127.0.0.1\n  \
         monitor --record <paths…> --journal <dir> [--detect] [--alert <sink>…] [--once]\n  \
         monitor status [--journal <dir>]            recorder health + source stats\n  \
         monitor <file> <journal>     journal one file append (hash-chained, legacy)\n  \
         journal-verify <journal>      verify journal hash chain\n  \
         run <pkg> <transcript>       create package + analyze transcript\n  \
         normalize <file> <format>     claude|codex|cline|roo|jsonl\n  \
         timeline|reconstruct <id> <events.json>  sorted incident timeline\n  \
         investigate <pkg>             verify + list manifest records\n  \
         replay <events.json>          replay events in order\n  \
         explain <rule-id>             show rule + MITRE mapping\n  \
         gaps [collected ...]          report evidence gaps\n  \
         lineage <agent> <tool> <dest>  human->agent->tool->destination graph\n  \
         correlate-cases <cases.json>  events shared across cases\n  \
         supply-chain <package.json>   inventory + audit dependencies\n  \
         provenance <tool> <input.json>  extract write target\n  \
         mcp <config.json>              audit MCP servers\n  \
         extensions <dir>               list .vsix / .extension files\n  \
         baseline create|check ...     known-good config baseline\n  \
         diff <a> <b>                  line-set diff\n  \
         simulate                      list scenarios\n  \
         selfcheck [root]              collector-core invariant checks\n  \
         benchmark <expected> <found> precision/recall\n  \
         journal <journal.jsonl>        verify hash chain\n  \
         inspect <pkg>                  case info + manifest count\n  \
         export <pkg> <json|csv>        export manifest records\n  \
         update-packs                   rule pack summary\n  \
         packs                         rules/chains/products counts\n  \
         mitigate [findings ...]         plan guardrails\n  \
         guard                          default guardrails\n  \
         open|import <pkg>             verify package\n  \
         store <dir> [put <file>]      content-addressed blob store\n  \
         compact <pkg>                 dedup summary\n  \
         case <pkg> <case-id>           create package\n  \
         correlate <events> <endpoint> correlate agent vs endpoint events\n  \
         endpoint <log>                 parse endpoint telemetry\n  \
         witness <claims> <endpoint>    corroborate claims\n  \
         catalog                        detection catalog\n  \
         index <pkg>                    build evidence index\n  \
         custody <pkg> <actor> <action> <artifact>\n  \
         proof <finding-id> <claim>    proof capsule\n  \
         receipt <receipt.json> <digest>  verify receipt\n  \
         notes <author> <text>          case note\n  \
         envhint|corpus|extinv|gentle|hostpersist|macoshost|mitre|accountability|accounts|agentcli|artmemo|yarasub|decode-payload|redact|sanitize|secretpat|ioc|shellshape|toolargs|fingerprint|integrity|unpack|live|realtime|repro|rulepack|productpack|supportpkg|schema|recorder|watch|progress|verify-crate|version-crate\n  \
         version                       print version",
        dfir_ai_version::VERSION
    );
}

/// Ingest sink adapting `collector::run` to a `casepkg::Builder`:
/// files go through the ordinary acquisition path, non-file records
/// (absent, symlink, skipped) are recorded as metadata only.
struct CasePkgIngest<'a> {
    builder: &'a mut dfir_ai_casepkg::Builder,
}

impl dfir_ai_collector::Ingest for CasePkgIngest<'_> {
    fn ingest(
        &mut self,
        _artifact: dfir_ai_collector::CollectedArtifact,
        record: dfir_ai_collector::ArtifactRecord,
    ) -> Result<(), dfir_ai_collector::CollectError> {
        let rec = dfir_ai_casepkg::ArtifactRecord {
            source_path: record.source_path.clone(),
            logical_path: record.logical_path,
            host: record.host,
            user: record.user,
            product: record.product,
            collector_rule: record.collector_rule,
            artifact_type: record.artifact_type,
            sensitivity: record.sensitivity,
            size: record.size as i64,
            mode: record.mode,
            status: record.status,
            method: record.method,
            error: record.error,
            symlink_target: record.symlink_target,
            ..Default::default()
        };
        let src = PathBuf::from(&rec.source_path);
        self.builder
            .ingest_file(&src, rec)
            .map_err(|e| dfir_ai_collector::CollectError::msg(e.to_string()))
    }

    fn record(
        &mut self,
        record: dfir_ai_collector::ArtifactRecord,
    ) -> Result<(), dfir_ai_collector::CollectError> {
        let rec = dfir_ai_casepkg::ArtifactRecord {
            source_path: record.source_path,
            logical_path: record.logical_path,
            host: record.host,
            user: record.user,
            product: record.product,
            collector_rule: record.collector_rule,
            artifact_type: record.artifact_type,
            sensitivity: record.sensitivity,
            size: record.size as i64,
            mode: record.mode,
            status: record.status,
            method: record.method,
            error: record.error,
            symlink_target: record.symlink_target,
            ..Default::default()
        };
        self.builder
            .record_non_file(rec)
            .map_err(|e| dfir_ai_collector::CollectError::msg(e.to_string()))
    }
}

fn home_dir() -> Result<PathBuf, Box<dyn std::error::Error>> {
    if let Ok(h) = std::env::var("HOME") {
        if !h.is_empty() {
            return Ok(PathBuf::from(h));
        }
    }
    if let Ok(h) = std::env::var("USERPROFILE") {
        if !h.is_empty() {
            return Ok(PathBuf::from(h));
        }
    }
    Err("no home directory (set HOME or USERPROFILE)".into())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let command = args.next();

    match command.as_deref() {
        Some("version") | Some("--version") | Some("-v") => {
            println!("{}", dfir_ai_version::version_string());
        }
        Some("help") | Some("--help") | Some("-h") | None => print_usage(),
        Some("collect") => {
            // Package form: collect --product <id> --path <root> --out <pkg>
            // composes products::manifest_paths + collector::run + a
            // casepkg::Builder, then seals. Single-file form stays below.
            let mut product: Option<String> = None;
            let mut root: Option<String> = None;
            let mut out: Option<String> = None;
            let mut rest: Vec<String> = Vec::new();
            let mut it = args.collect::<Vec<String>>().into_iter();
            while let Some(arg) = it.next() {
                match arg.as_str() {
                    "--product" => {
                        product = Some(it.next().ok_or("--product needs a value")?);
                    }
                    "--path" => {
                        root = Some(it.next().ok_or("--path needs a value")?);
                    }
                    "--out" => {
                        out = Some(it.next().ok_or("--out needs a value")?);
                    }
                    other if other.starts_with("--") => {
                        return Err(format!("unknown collect flag: {other}").into());
                    }
                    other => rest.push(other.to_string()),
                }
            }
            if let Some(product) = product {
                let Some(out) = out else {
                    eprintln!("usage: dfir-ai collect --product <id> [--path <root>] --out <pkg>");
                    std::process::exit(2);
                };
                let root = match root {
                    Some(r) => PathBuf::from(r),
                    None => home_dir()?,
                };
                let manifest = dfir_ai_products::manifest_all_platforms(&product)?
                    .ok_or_else(|| format!("no collector manifest for product {product:?}"))?;
                let info = dfir_ai_casepkg::CaseInfo {
                    collection_args: vec!["collect".into(), "--product".into(), product.clone()],
                    ..Default::default()
                };
                let mut builder = dfir_ai_casepkg::Builder::new(Path::new(&out), &product, info)?;
                let mut sink = CasePkgIngest {
                    builder: &mut builder,
                };
                let opts = dfir_ai_collector::Options {
                    profile_root: root.clone(),
                    config_root: root.join(".config"),
                    system_root: root.clone(),
                    host: std::env::var("HOSTNAME")
                        .or_else(|_| std::env::var("COMPUTERNAME"))
                        .unwrap_or_default(),
                    product: product.clone(),
                    ..Default::default()
                };
                let stats = dfir_ai_collector::run(&mut sink, &manifest, opts)?;
                builder.seal()?;
                builder.close();
                println!(
                    "collected {product} into {out}: {} processed, {} acquired, {} not present, {} failed",
                    stats.processed, stats.acquired, stats.not_present, stats.failed
                );
                return Ok(());
            }
            if !rest.is_empty() {
                let path = rest.into_iter().next().unwrap();
                let collected_at = format!(
                    "unix:{}",
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|duration| duration.as_secs())
                        .unwrap_or(0)
                );
                let artifact = collect_file(Path::new(&path), None, &collected_at)?;
                println!("{}", serde_json::to_string_pretty(&artifact.metadata)?);
                return Ok(());
            }
            eprintln!("usage: dfir-ai collect <path> | collect --product <id> [--path <root>] --out <pkg>");
            std::process::exit(2);
        }
        Some("scan") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai scan <transcript.jsonl>");
                std::process::exit(2);
            };
            let result = dfir_ai_analysis::analyze_transcript_file(Path::new(&path))?;
            println!(
                "events: {} abliteration findings: {}",
                result.events,
                result.abliteration_findings.len()
            );
            for finding in &result.abliteration_findings {
                println!("  {finding:?}");
            }
        }
        Some("detect") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai detect <transcript.jsonl>");
                std::process::exit(2);
            };
            let result = dfir_ai_analysis::analyze_transcript_file(Path::new(&path))?;
            println!(
                "events: {} abliteration findings: {}",
                result.events,
                result.abliteration_findings.len()
            );
        }
        Some("analyze") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai analyze <transcript.jsonl>");
                std::process::exit(2);
            };
            let result = dfir_ai_analysis::analyze_transcript_file(Path::new(&path))?;
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Some("verify") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai verify <package>");
                std::process::exit(2);
            };
            let records = verify_package(Path::new(&path))?;
            println!("verified {} manifest records in {}", records.len(), path);
        }
        Some("report") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai report <transcript.jsonl> [--format json|csv|stix|ocsf|sarif|html]");
                std::process::exit(2);
            };
            let mut format = ReportFormat::Json;
            while let Some(arg) = args.next() {
                if arg == "--format" {
                    let Some(value) = args.next() else {
                        eprintln!("--format requires a value");
                        std::process::exit(2);
                    };
                    format = ReportFormat::parse(&value).unwrap_or_else(|| {
                        eprintln!("unknown report format: {value}");
                        std::process::exit(2);
                    });
                }
            }

            let result = dfir_ai_analysis::analyze_transcript_file(Path::new(&path))?;
            let findings: Vec<Finding> = result
                .abliteration_findings
                .iter()
                .map(abliteration_to_finding)
                .collect();
            println!("{}", render(&findings, format)?);
        }
        Some("decode") => {
            let input = match args.next().as_deref() {
                Some("-") | None => {
                    let mut text = String::new();
                    std::io::stdin().read_to_string(&mut text)?;
                    text
                }
                Some(path) => std::fs::read_to_string(path)?,
            };
            println!("{}", decode_input(input.trim()));
        }
        Some("scan-repo") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai scan-repo <dir>");
                std::process::exit(2);
            };
            let mut hits = 0;
            for file in walk_files(Path::new(&path)) {
                let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name.contains("hook") || name == ".mcp.json" || name == "settings.json" {
                    println!("hook/config: {}", file.display());
                    hits += 1;
                }
                if let Ok(text) = std::fs::read_to_string(&file) {
                    if text.contains("mcpServers") {
                        println!("mcp config: {}", file.display());
                        hits += 1;
                    }
                }
            }
            println!("scan-repo hits: {hits}");
        }
        Some("hunt") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai hunt <dir> [ioc ...]");
                std::process::exit(2);
            };
            let iocs: Vec<String> = args.collect();
            let iocs: Vec<String> = if iocs.is_empty() {
                vec![
                    "s1ngularity".into(),
                    "Shai-Hulud".into(),
                    "keyv".into(),
                    "SANDWORM_MODE".into(),
                    "postmark-mcp".into(),
                ]
            } else {
                iocs
            };

            let mut hits = 0;
            for file in walk_files(Path::new(&path)) {
                if let Ok(text) = std::fs::read_to_string(&file) {
                    for ioc in &iocs {
                        if text.contains(ioc.as_str()) {
                            println!("{}: {}", file.display(), ioc);
                            hits += 1;
                        }
                    }
                }
            }
            println!("hunt hits: {hits}");
        }
        Some("products") => {
            for product in dfir_ai_products::all()? {
                println!("{} ({})", product.id, product.name);
            }
        }
        Some("detect-products") => {
            let home = args.next().map(PathBuf::from).unwrap_or_else(|| {
                PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()))
            });
            for detection in detect_all(&home)? {
                println!(
                    "{:<20} {}",
                    detection.product.id,
                    if detection.detected {
                        "detected"
                    } else {
                        "not detected"
                    }
                );
            }
        }
        Some("rules") => {
            let sub = args.next();
            if sub.as_deref() == Some("list") {
                let mut rules = builtin_rules();
                rules.extend(pack_rules()?);
                for rule in &rules {
                    println!("{} [{:?}] {}", rule.id, rule.severity, rule.title);
                }
                println!("rules: {}", rules.len());
            } else {
                eprintln!("usage: dfir-ai rules list");
                std::process::exit(2);
            }
        }
        Some("chains") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai chains <events.json>");
                std::process::exit(2);
            };
            let events: Vec<dfir_ai_detect::Event> =
                serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            let findings = detect_events(&events, &builtin_rules());
            for chain_finding in match_chains(&events, &findings, &builtin_chains()) {
                println!(
                    "{} [{}] {:?}",
                    chain_finding.chain_id, chain_finding.severity, chain_finding.event_ids
                );
            }
        }
        Some("keygen") => {
            let (Some(priv_path), Some(pub_path)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai keygen <priv> <pub>");
                std::process::exit(2);
            };
            generate_key(Path::new(&priv_path), Path::new(&pub_path))?;
            println!("wrote {priv_path} and {pub_path}");
        }
        Some("sign") => {
            let (Some(pkg), Some(key)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai sign <pkg> <key>");
                std::process::exit(2);
            };
            sign(Path::new(&pkg), Path::new(&key))?;
            println!("signed {pkg}");
        }
        Some("seal-verify") => {
            let Some(pkg) = args.next() else {
                eprintln!("usage: dfir-ai seal-verify <pkg> [pubkey]");
                std::process::exit(2);
            };
            let result = verify(Path::new(&pkg), args.next().as_deref())?;
            println!("present: {} valid: {}", result.present, result.valid);
            if let Some(reason) = &result.reason {
                println!("reason: {reason}");
            }
        }
        Some("image") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai image <path>");
                std::process::exit(2);
            };
            println!("kind: {:?}", identify(Path::new(&path))?);
            match read_gpt_partitions(Path::new(&path)) {
                Ok(partitions) => {
                    for partition in partitions {
                        println!(
                            "partition {}: LBA {}..{} ({} bytes) {}",
                            partition.index,
                            partition.first_lba,
                            partition.last_lba,
                            partition.size_bytes,
                            partition.type_guid
                        );
                    }
                }
                Err(error) => println!("gpt: {error}"),
            }
        }
        Some("serve") => {
            let Some(pkg) = args.next() else {
                eprintln!("usage: dfir-ai serve <pkg> [addr]");
                std::process::exit(2);
            };
            let addr = args.next().unwrap_or_else(|| "127.0.0.1:8080".into());
            // Accept `host:port` or a bare port; the server binds loopback
            // only, so the host part is informational.
            let port: u16 = addr
                .rsplit_once(':')
                .map(|(_, p)| p)
                .unwrap_or(&addr)
                .parse()
                .unwrap_or(8080);
            let server =
                dfir_ai_serve::Server::load(Path::new(&pkg), dfir_ai_serve::Options::default())?;
            let (listener, url) = dfir_ai_serve::Server::listen(port)?;
            println!("serving {} on {url}", pkg);
            server.serve(listener)?;
        }
        Some("monitor") => {
            let rest: Vec<String> = args.collect();
            match dfir_ai_monitor::parse_monitor_args(&rest)? {
                dfir_ai_monitor::MonitorCommand::Record(cfg) => {
                    let summary = dfir_ai_monitor::run_record(&cfg)?;
                    println!(
                        "monitor: journaled {} records to {} (head {})",
                        summary.records,
                        summary.journal.display(),
                        summary.head
                    );
                    println!(
                        "monitor: {} finding(s), journal verify {}",
                        summary.findings,
                        if summary.verify_ok { "OK" } else { "FAILED" }
                    );
                    if !summary.verify_ok {
                        std::process::exit(1);
                    }
                }
                dfir_ai_monitor::MonitorCommand::Status(dir) => {
                    let st = dfir_ai_monitor::run_status(&dir)?;
                    println!(
                        "monitor status: {} source(s), live={} (dir {})",
                        st.sources.len(),
                        st.live(std::time::SystemTime::now()),
                        dir.display()
                    );
                    for s in &st.sources {
                        println!(
                            "  {} [{:?}] records={} gaps={} missing_seq={} problems={}",
                            s.name,
                            s.state,
                            s.records,
                            s.gaps,
                            s.missing_seq,
                            s.problems.len()
                        );
                    }
                }
                dfir_ai_monitor::MonitorCommand::Legacy { file, journal } => {
                    let (offset, lines) = dfir_ai_monitor::read_new_lines(Path::new(&file), 0)?;
                    for (index, line) in lines.iter().enumerate() {
                        append_event(Path::new(&journal), index as u64 + 1, &file, line)?;
                    }
                    println!(
                        "journaled {} lines from {file} (offset {offset})",
                        lines.len()
                    );
                }
            }
        }
        Some("journal-verify") => {
            let Some(journal) = args.next() else {
                eprintln!("usage: dfir-ai journal-verify <journal>");
                std::process::exit(2);
            };
            let state = verify_journal(Path::new(&journal))?;
            println!(
                "journal: {} records, last hash {}",
                state.count, state.last_hash
            );
        }
        Some("encrypt") => {
            let (Some(input), Some(output)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai encrypt <input> <output> [passphrase]");
                std::process::exit(2);
            };
            let passphrase = args.next().unwrap_or_else(|| "dfir-ai".into());
            encrypt_file(Path::new(&input), Path::new(&output), &passphrase)?;
            println!("encrypted {input} -> {output}");
        }
        Some("decrypt") => {
            let (Some(input), Some(output)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai decrypt <input> <output> [passphrase]");
                std::process::exit(2);
            };
            let passphrase = args.next().unwrap_or_else(|| "dfir-ai".into());
            decrypt_file(Path::new(&input), Path::new(&output), &passphrase)?;
            println!("decrypted {input} -> {output}");
        }
        Some("run") => {
            let (Some(pkg), Some(transcript)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai run <pkg> <transcript.jsonl>");
                std::process::exit(2);
            };
            let now = format!(
                "unix:{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            );
            dfir_ai_casepkg::create_package(Path::new(&pkg), "run", &now)?;
            dfir_ai_casepkg::add_artifact(Path::new(&pkg), Path::new(&transcript), None, &now)?;
            let result = dfir_ai_analysis::analyze_transcript_file(Path::new(&transcript))?;
            println!(
                "run: {} events, {} abliteration findings",
                result.events,
                result.abliteration_findings.len()
            );
            for finding in &result.abliteration_findings {
                println!("  {finding:?}");
            }
        }
        Some("normalize") => {
            let (Some(path), Some(format)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai normalize <file> <claude|codex|cline|roo|jsonl>");
                std::process::exit(2);
            };
            let text = std::fs::read_to_string(&path)?;
            let events = dfir_ai_normalize::normalize_transcript(&text, &format)?;
            println!("{}", serde_json::to_string_pretty(&events)?);
        }
        Some("timeline") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai timeline <events.json>");
                std::process::exit(2);
            };
            let events: Vec<dfir_ai_reconstruct::TimelineEvent> =
                serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            let incident = dfir_ai_reconstruct::reconstruct("timeline", events);
            println!("{}", serde_json::to_string_pretty(&incident)?);
        }
        Some("investigate") => {
            let Some(pkg) = args.next() else {
                eprintln!("usage: dfir-ai investigate <pkg>");
                std::process::exit(2);
            };
            let records = verify_package(Path::new(&pkg))?;
            println!("investigate {pkg}: {} manifest records", records.len());
            for record in &records {
                println!(
                    "  {} {} {}",
                    record.sha256, record.size_bytes, record.source
                );
            }
        }
        Some("replay") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai replay <events.json>");
                std::process::exit(2);
            };
            let events: Vec<dfir_ai_detect::Event> =
                serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            for (index, event) in events.iter().enumerate() {
                println!(
                    "{index}: {} {} {} {}",
                    event.id, event.event_type, event.tool, event.command
                );
            }
        }
        Some("explain") => {
            let Some(rule_id) = args.next() else {
                eprintln!("usage: dfir-ai explain <rule-id>");
                std::process::exit(2);
            };
            let mut rules = builtin_rules();
            rules.extend(pack_rules()?);
            let Some(rule) = rules.iter().find(|r| r.id == rule_id) else {
                eprintln!("unknown rule: {rule_id}");
                std::process::exit(1);
            };
            println!("{} [{:?}] {}", rule.id, rule.severity, rule.title);
            println!(
                "mitre_atlas: {:?} mitre_attack: {:?}",
                rule.mitre_atlas, rule.mitre_attack
            );
            println!(
                "mitre: {}",
                serde_json::to_string(&dfir_ai_mitre::map_rule(&rule.id))?
            );
        }
        Some("gaps") => {
            let collected: Vec<String> = args.collect();
            for gap in dfir_ai_gaps::find_gaps(&collected) {
                println!("{}: {} -> {}", gap.area, gap.missing, gap.suggestion);
            }
        }
        Some("lineage") => {
            let (Some(agent), Some(tool), Some(destination)) =
                (args.next(), args.next(), args.next())
            else {
                eprintln!("usage: dfir-ai lineage <agent> <tool> <destination>");
                std::process::exit(2);
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_lineage::build_lineage(
                    &agent,
                    &tool,
                    &destination
                ))?
            );
        }
        Some("correlate-cases") => {
            // Package form: correlate-cases <pkg> <pkg> … — verify each
            // package and report what they share (crosscase::run).
            // Single-file form: correlate-cases <cases.json> (CaseSummary list).
            let rest: Vec<String> = args.collect();
            if rest.len() >= 2 {
                let pkgs: Vec<&Path> = rest.iter().map(Path::new).collect();
                let report = dfir_ai_crosscase::run(&pkgs, &dfir_ai_crosscase::Options::default())?;
                println!("{}", serde_json::to_string_pretty(&report)?);
                return Ok(());
            }
            let Some(path) = rest.into_iter().next() else {
                eprintln!(
                    "usage: dfir-ai correlate-cases <cases.json> | correlate-cases <pkg> <pkg> …"
                );
                std::process::exit(2);
            };
            let cases: Vec<dfir_ai_crosscase::CaseSummary> =
                serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_crosscase::correlate_cases(&cases))?
            );
        }
        Some("reconstruct") => {
            let (Some(id), Some(path)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai reconstruct <id> <events.json>");
                std::process::exit(2);
            };
            let events: Vec<dfir_ai_reconstruct::TimelineEvent> =
                serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_reconstruct::reconstruct(&id, events))?
            );
        }
        Some("supply-chain") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai supply-chain <package.json>");
                std::process::exit(2);
            };
            let components =
                dfir_ai_supplychain::inventory_from_package_json(&std::fs::read_to_string(&path)?);
            println!("components: {}", components.len());
            for finding in dfir_ai_supplychain::audit_components(&components) {
                println!(
                    "  {} {} [{}]",
                    finding.component, finding.issue, finding.severity
                );
            }
        }
        Some("provenance") => {
            let (Some(tool), Some(path)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai provenance <tool> <input.json>");
                std::process::exit(2);
            };
            let input: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            match dfir_ai_provenance::extract_write_target(&tool, &input) {
                Some(target) => println!("{} via {}", target.path, target.method),
                None => println!("no write target"),
            }
        }
        Some("mcp") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai mcp <config.json>");
                std::process::exit(2);
            };
            let servers = dfir_ai_mcpaudit::parse_mcp_config(&std::fs::read_to_string(&path)?)?;
            println!("servers: {}", servers.len());
            for finding in dfir_ai_mcpaudit::audit_servers(&servers) {
                println!(
                    "  {} {} [{}]",
                    finding.server, finding.issue, finding.severity
                );
            }
        }
        Some("extensions") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai extensions <dir>");
                std::process::exit(2);
            };
            for file in walk_files(Path::new(&path)) {
                let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name.ends_with(".vsix") || name.ends_with(".extension") {
                    println!("{}", file.display());
                }
            }
        }
        Some("baseline") => {
            let sub = args.next();
            match sub.as_deref() {
                Some("create") => {
                    let Some(path) = args.next() else {
                        eprintln!("usage: dfir-ai baseline create <dir>");
                        std::process::exit(2);
                    };
                    let baseline = dfir_ai_baseline::create(Path::new(&path));
                    println!("{}", serde_json::to_string_pretty(&baseline)?);
                }
                Some("check") => {
                    let (Some(baseline_path), Some(path)) = (args.next(), args.next()) else {
                        eprintln!("usage: dfir-ai baseline check <baseline.json> <dir>");
                        std::process::exit(2);
                    };
                    let baseline: dfir_ai_baseline::Baseline =
                        serde_json::from_str(&std::fs::read_to_string(&baseline_path)?)?;
                    for drift in dfir_ai_baseline::check(Path::new(&path), &baseline)? {
                        println!("{}: {}", drift.logical_path, drift.kind);
                    }
                }
                _ => {
                    eprintln!("usage: dfir-ai baseline create|check ...");
                    std::process::exit(2);
                }
            }
        }
        Some("diff") => {
            let (Some(a), Some(b)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai diff <file-a> <file-b>");
                std::process::exit(2);
            };
            let left_text = std::fs::read_to_string(&a)?;
            let right_text = std::fs::read_to_string(&b)?;
            let left: std::collections::HashSet<&str> = left_text.lines().collect();
            let right: std::collections::HashSet<&str> = right_text.lines().collect();
            for line in left.difference(&right) {
                println!("- {line}");
            }
            for line in right.difference(&left) {
                println!("+ {line}");
            }
        }
        Some("simulate") => {
            for scenario in dfir_ai_simulate::scenarios() {
                println!("{scenario}");
            }
        }
        Some("selfcheck") => {
            let root = args.next().unwrap_or_else(|| ".".into());
            for check in dfir_ai_selfcheck::run_checks(Path::new(&root)) {
                println!(
                    "{}: {}",
                    check.name,
                    if check.passed { "ok" } else { "FAIL" }
                );
            }
        }
        Some("benchmark") => {
            let (Some(expected), Some(found)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai benchmark <expected.json> <found.json>");
                std::process::exit(2);
            };
            let expected: Vec<String> = serde_json::from_str(&std::fs::read_to_string(&expected)?)?;
            let found: Vec<String> = serde_json::from_str(&std::fs::read_to_string(&found)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_benchmark::score(&expected, &found))?
            );
        }
        Some("journal") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai journal <journal.jsonl>");
                std::process::exit(2);
            };
            let state = dfir_ai_hashchain::verify_chain(Path::new(&path))?;
            println!(
                "journal: {} records, last hash {}",
                state.count, state.last_hash
            );
        }
        Some("inspect") => {
            let Some(pkg) = args.next() else {
                eprintln!("usage: dfir-ai inspect <pkg>");
                std::process::exit(2);
            };
            let info =
                std::fs::read_to_string(Path::new(&pkg).join("case.json")).unwrap_or_default();
            println!("case.json: {info}");
            println!(
                "format: {}",
                dfir_ai_compat::detect_version(Path::new(&pkg))
            );
            let records = verify_package(Path::new(&pkg))?;
            println!("manifest records: {}", records.len());
            println!(
                "overlay: {}",
                dfir_ai_overlay::overlay_dir(Path::new(&pkg)).display()
            );
        }
        Some("export") => {
            let (Some(pkg), Some(format)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai export <pkg> <json|csv>");
                std::process::exit(2);
            };
            let records = verify_package(Path::new(&pkg))?;
            let export_records: Vec<dfir_ai_export::ExportRecord> = records
                .iter()
                .map(|r| dfir_ai_export::ExportRecord {
                    id: r.id.clone(),
                    kind: "artifact".into(),
                    summary: format!("{} {}", r.sha256, r.source),
                })
                .collect();
            match format.as_str() {
                "csv" => println!("{}", dfir_ai_export::export_csv(&export_records)),
                _ => println!("{}", dfir_ai_export::export_json(&export_records)),
            }
        }
        Some("update-packs") => {
            let mut rules = builtin_rules();
            rules.extend(pack_rules()?);
            println!("rules: {} (starter+community+threatdefence)", rules.len());
            println!("packs: starter, community, threatdefence-network, threatdefence-sigma, threatdefence-yara");
        }
        Some("packs") => {
            let mut rules = builtin_rules();
            rules.extend(pack_rules()?);
            println!("rules: {}", rules.len());
            println!("chains: {}", builtin_chains().len());
            println!("products: {}", dfir_ai_products::all()?.len());
        }
        Some("mitigate") => {
            let findings: Vec<String> = args.collect();
            for mitigation in dfir_ai_mitigate::plan_mitigations(&findings) {
                println!(
                    "{} [{}] {}",
                    mitigation.id, mitigation.severity, mitigation.description
                );
            }
        }
        Some("guard") => {
            for mitigation in dfir_ai_mitigate::plan_mitigations(&[
                "hook installed".into(),
                "mcp server unpinned".into(),
            ]) {
                println!(
                    "{} [{}] {}",
                    mitigation.id, mitigation.severity, mitigation.description
                );
            }
        }
        Some("open") | Some("import") => {
            let Some(pkg) = args.next() else {
                eprintln!("usage: dfir-ai open|import <pkg>");
                std::process::exit(2);
            };
            let records = verify_package(Path::new(&pkg))?;
            println!("opened {pkg}: {} records", records.len());
        }
        Some("store") => {
            let Some(dir) = args.next() else {
                eprintln!("usage: dfir-ai store <dir> [put <file>]");
                std::process::exit(2);
            };
            let store = dfir_ai_store::Store::new(Path::new(&dir));
            if args.next().as_deref() == Some("put") {
                if let Some(file) = args.next() {
                    let bytes = std::fs::read(&file)?;
                    println!("{}", store.put(&bytes));
                }
            } else {
                println!("blobs: {}", store.count());
            }
        }
        Some("compact") => {
            let Some(pkg) = args.next() else {
                eprintln!("usage: dfir-ai compact <pkg>");
                std::process::exit(2);
            };
            let records = verify_package(Path::new(&pkg))?;
            println!(
                "compacted {pkg}: {} records (dedup by sha256)",
                records.len()
            );
        }
        Some("case") => {
            let (Some(pkg), Some(case_id)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai case <pkg> <case-id>");
                std::process::exit(2);
            };
            let now = format!(
                "unix:{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            );
            dfir_ai_casepkg::create_package(Path::new(&pkg), &case_id, &now)?;
            println!("created {pkg} ({case_id})");
        }
        Some("correlate") => {
            let (Some(events_path), Some(endpoint_path)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai correlate <events.json> <endpoint.json>");
                std::process::exit(2);
            };
            let events: Vec<dfir_ai_correlate::CorrelateInput> =
                serde_json::from_str(&std::fs::read_to_string(&events_path)?)?;
            let endpoint: Vec<dfir_ai_correlate::CorrelateInput> =
                serde_json::from_str(&std::fs::read_to_string(&endpoint_path)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_correlate::correlate(&events, &endpoint))?
            );
        }
        Some("endpoint") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai endpoint <log>");
                std::process::exit(2);
            };
            let events = dfir_ai_endpoint::parse_log(&std::fs::read_to_string(&path)?)?;
            println!("{}", serde_json::to_string_pretty(&events)?);
        }
        Some("witness") => {
            let (Some(claims_path), Some(endpoint_path)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai witness <claims.json> <endpoint.json>");
                std::process::exit(2);
            };
            let claims: Vec<String> =
                serde_json::from_str(&std::fs::read_to_string(&claims_path)?)?;
            let endpoint: Vec<String> =
                serde_json::from_str(&std::fs::read_to_string(&endpoint_path)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_witness::apply_witness(
                    &claims,
                    &endpoint,
                    !endpoint.is_empty()
                ))?
            );
        }
        Some("catalog") => {
            for entry in dfir_ai_catalog::catalog() {
                println!("{} [{}] {}", entry.id, entry.severity, entry.title);
            }
        }
        Some("index") => {
            let Some(pkg) = args.next() else {
                eprintln!("usage: dfir-ai index <pkg>");
                std::process::exit(2);
            };
            let records = verify_package(Path::new(&pkg))?;
            let entries: Vec<dfir_ai_index::IndexEntry> = records
                .iter()
                .map(|r| dfir_ai_index::IndexEntry {
                    id: r.id.clone(),
                    path: r.source.clone(),
                    sha256: r.sha256.clone(),
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_index::build_index(entries))?
            );
        }
        Some("custody") => {
            let (Some(pkg), Some(actor), Some(action), Some(artifact)) =
                (args.next(), args.next(), args.next(), args.next())
            else {
                eprintln!("usage: dfir-ai custody <pkg> <actor> <action> <artifact>");
                std::process::exit(2);
            };
            dfir_ai_custody::log(
                Path::new(&pkg),
                dfir_ai_custody::CustodyRecord {
                    actor,
                    action,
                    artifact,
                    note: String::new(),
                },
            )?;
            println!("custody logged");
        }
        Some("proof") => {
            let (Some(finding_id), Some(claim)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai proof <finding-id> <claim>");
                std::process::exit(2);
            };
            let capsule = dfir_ai_proof::build_capsule(&finding_id, &claim, Vec::new());
            println!("{}", serde_json::to_string_pretty(&capsule)?);
        }
        Some("receipt") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai receipt <receipt.json> <expected-digest>");
                std::process::exit(2);
            };
            let expected = args.next().unwrap_or_default();
            let receipt: dfir_ai_receipt::Receipt =
                serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            println!(
                "valid: {}",
                dfir_ai_receipt::verify_receipt(&receipt, &expected)
            );
        }
        Some("notes") => {
            let (Some(author), Some(text)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai notes <author> <text>");
                std::process::exit(2);
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_notes::add_note(&author, &text))?
            );
        }
        Some("envhint") => {
            println!("{}", dfir_ai_envhint::hint());
        }
        Some("corpus") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai corpus <case.json>");
                std::process::exit(2);
            };
            let case = dfir_ai_corpus::load_case(&std::fs::read_to_string(&path)?)?;
            println!("{}", serde_json::to_string_pretty(&case)?);
        }
        Some("extinv") => {
            let (Some(source), Some(path)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai extinv <source> <items.json>");
                std::process::exit(2);
            };
            let items: Vec<String> = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_extinv::inventory(&source, items))?
            );
        }
        Some("gentle") => {
            let findings: Vec<String> = args.collect();
            println!("{}", dfir_ai_gentle::summarize(&findings));
        }
        Some("hostpersist") => {
            for location in dfir_ai_hostpersist::known_locations() {
                println!("{} {}", location.kind, location.path);
            }
        }
        Some("macoshost") => {
            let home = args.next().map(PathBuf::from).unwrap_or_else(|| {
                PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()))
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_macoshost::collect(&home))?
            );
        }
        Some("mitre") => {
            let Some(rule_id) = args.next() else {
                eprintln!("usage: dfir-ai mitre <rule-id>");
                std::process::exit(2);
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_mitre::map_rule(&rule_id))?
            );
        }
        Some("accountability") => {
            // Package form: accountability <pkg> [--format json|markdown]
            // — build the attribution report from the sealed case.
            // Legacy form: accountability <by> <basis> — one auth record.
            let first = args.next();
            let Some(first) = first else {
                eprintln!("usage: dfir-ai accountability <pkg> [--format json|markdown] | accountability <by> <basis>");
                std::process::exit(2);
            };
            if Path::new(&first).is_dir() {
                let mut format = "json".to_string();
                while let Some(arg) = args.next() {
                    if arg == "--format" {
                        format = args.next().unwrap_or_else(|| "json".into());
                    }
                }
                let pkg = Path::new(&first);
                let events = dfir_ai_analysis::load_events(pkg)
                    .into_iter()
                    .map(|e| dfir_ai_accountability::from_schema_event(&e))
                    .collect();
                let findings = dfir_ai_analysis::load_findings(pkg)
                    .into_iter()
                    .map(|f| dfir_ai_accountability::from_schema_finding(&f))
                    .collect();
                let mut header = dfir_ai_accountability::Header::default();
                if let Ok(man) = dfir_ai_casepkg::read_manifest(pkg) {
                    header.case_id = man.case_id.clone();
                    header.host = man.host.clone();
                    header.os = man.os.clone();
                    header.created_utc = man.created_utc.clone();
                }
                if let Ok(res) = dfir_ai_casepkg::verify(pkg, true) {
                    header.verify.result = if res.is_clean() {
                        "VERIFIED".into()
                    } else {
                        "FAILED".into()
                    };
                    header.verify.problems = res.problems.clone();
                }
                dfir_ai_accountability::derive_header(pkg, &mut header);
                let input = dfir_ai_accountability::Input {
                    events,
                    findings,
                    header,
                    tool_version: dfir_ai_version::VERSION.into(),
                    generated_utc: dfir_ai_accountability::now_utc(),
                    ..Default::default()
                };
                let rep = dfir_ai_accountability::build(
                    &input,
                    &dfir_ai_accountability::Options::default(),
                );
                if format == "markdown" {
                    println!("{}", dfir_ai_accountability::markdown(&rep));
                } else {
                    println!("{}", serde_json::to_string_pretty(&rep)?);
                }
                return Ok(());
            }
            let Some(basis) = args.next() else {
                eprintln!("usage: dfir-ai accountability <pkg> [--format json|markdown] | accountability <by> <basis>");
                std::process::exit(2);
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_accountability::authorize(
                    &first, &basis, "now"
                ))?
            );
        }
        Some("accounts") => {
            let (Some(path), Some(product)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai accounts <path> <product>");
                std::process::exit(2);
            };
            println!("{}", dfir_ai_accounts::key_for_path(&path, &product));
        }
        Some("agentcli") => {
            for agent in dfir_ai_agentcli::known_agents() {
                println!("{} {} {}", agent.name, agent.binary, agent.config_dir);
            }
        }
        Some("artmemo") => {
            let (Some(artifact_id), Some(note)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai artememo <artifact-id> <note>");
                std::process::exit(2);
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_artmemo::add_memo(&artifact_id, &note))?
            );
        }
        Some("yarasub") => {
            let (Some(template), Some(path)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai yarasub <template> <values.json>");
                std::process::exit(2);
            };
            let values: std::collections::HashMap<String, String> =
                serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            let pairs: Vec<(&str, &str)> = values
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            println!("{}", dfir_ai_yarasub::substitute(&template, &pairs));
        }
        Some("decode-payload") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai decode-payload <file>");
                std::process::exit(2);
            };
            println!(
                "{}",
                dfir_ai_decode::decode_payload(&std::fs::read_to_string(&path)?)?
            );
        }
        Some("redact") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai redact <file>");
                std::process::exit(2);
            };
            println!(
                "{}",
                dfir_ai_redact::redact(&std::fs::read_to_string(&path)?)
            );
        }
        Some("sanitize") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai sanitize <file>");
                std::process::exit(2);
            };
            println!(
                "{}",
                dfir_ai_sanitize::terminal(&std::fs::read_to_string(&path)?)
            );
        }
        Some("secretpat") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai secretpat <file>");
                std::process::exit(2);
            };
            for secret in dfir_ai_secretpat::find_secrets(&std::fs::read_to_string(&path)?) {
                println!("{} {}", secret.kind, secret.value);
            }
        }
        Some("ioc") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai ioc <file>");
                std::process::exit(2);
            };
            for ioc in dfir_ai_ioc::parse_iocs(&std::fs::read_to_string(&path)?) {
                println!("{} {} {}", ioc.kind, ioc.value, ioc.source);
            }
        }
        Some("shellshape") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai shellshape <file>");
                std::process::exit(2);
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_shellshape::shape(
                    &std::fs::read_to_string(&path)?
                ))?
            );
        }
        Some("toolargs") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai toolargs <input.json>");
                std::process::exit(2);
            };
            let input: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            println!(
                "{}",
                dfir_ai_toolargs::primary_arg(&input).unwrap_or_default()
            );
        }
        Some("fingerprint") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai fingerprint <file>");
                std::process::exit(2);
            };
            println!(
                "{}",
                dfir_ai_fingerprint::fingerprint(&std::fs::read(&path)?)
            );
        }
        Some("integrity") => {
            let (Some(path), Some(expected)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai integrity <file> <expected-sha256>");
                std::process::exit(2);
            };
            println!(
                "ok: {}",
                dfir_ai_integrity::verify_file(Path::new(&path), &expected)?
            );
        }
        Some("unpack") => {
            let Some(pkg) = args.next() else {
                eprintln!("usage: dfir-ai unpack <pkg>");
                std::process::exit(2);
            };
            println!(
                "unpacked {} files",
                dfir_ai_unpack::unpack(Path::new(&pkg))?
            );
        }
        Some("live") => {
            for stage in dfir_ai_live::volatile_order() {
                println!("{stage}");
            }
        }
        Some("realtime") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai realtime <log>");
                std::process::exit(2);
            };
            for line in std::fs::read_to_string(&path)?.lines() {
                for finding in dfir_ai_realtime::detect_line(line) {
                    println!("{} [{}]", finding.rule_id, finding.severity);
                }
            }
        }
        Some("repro") => {
            let (Some(expected), Some(actual)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai repro <expected> <actual>");
                std::process::exit(2);
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_repro::reproduce(&expected, &actual))?
            );
        }
        Some("rulepack") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai rulepack <pack.json>");
                std::process::exit(2);
            };
            let pack = dfir_ai_rulepack::validate_pack(&std::fs::read_to_string(&path)?)?;
            println!("{}", serde_json::to_string_pretty(&pack)?);
        }
        Some("productpack") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai productpack <pack.json>");
                std::process::exit(2);
            };
            let pack = dfir_ai_productpack::parse_pack(&std::fs::read_to_string(&path)?)?;
            println!("{}", serde_json::to_string_pretty(&pack)?);
        }
        Some("supportpkg") => {
            let (Some(case_id), Some(path)) = (args.next(), args.next()) else {
                eprintln!("usage: dfir-ai supportpkg <case-id> <files.json>");
                std::process::exit(2);
            };
            let files: Vec<String> = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&dfir_ai_supportpkg::build(&case_id, files))?
            );
        }
        Some("schema") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai schema <event.json>");
                std::process::exit(2);
            };
            let value: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            dfir_ai_schema::validate_event(&value)?;
            println!("valid");
        }
        Some("recorder") => {
            let (Some(dir), Some(source), Some(line)) = (args.next(), args.next(), args.next())
            else {
                eprintln!("usage: dfir-ai recorder <dir> <source> <line>");
                std::process::exit(2);
            };
            println!(
                "{}",
                dfir_ai_recorder::capture(Path::new(&dir), &source, &line)?.display()
            );
        }
        Some("watch") => {
            let Some(path) = args.next() else {
                eprintln!("usage: dfir-ai watch <dir>");
                std::process::exit(2);
            };
            let mut known = std::collections::HashSet::new();
            println!(
                "watching {} ({} new files)",
                path,
                dfir_ai_watch::poll_new_files(Path::new(&path), &mut known).len()
            );
        }
        Some("progress") => {
            let total: usize = args.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            let mut progress = dfir_ai_progress::Progress::new(total);
            for _ in 0..total {
                progress.next("stage");
            }
            println!("done: {}/{}", progress.stage, progress.total);
        }
        Some("verify-crate") => {
            let Some(pkg) = args.next() else {
                eprintln!("usage: dfir-ai verify-crate <pkg>");
                std::process::exit(2);
            };
            println!(
                "verified {} records",
                dfir_ai_verify::verify(Path::new(&pkg))?
            );
        }
        Some("version-crate") => {
            println!("{}", dfir_ai_version::version_string());
        }
        Some(other) => {
            eprintln!("unknown command: {other}");
            print_usage();
            std::process::exit(2);
        }
    }

    Ok(())
}

fn abliteration_to_finding(finding: &AbliterationFinding) -> Finding {
    let (rule_id, title, severity) = match &finding.signature {
        AbliterationSignature::ZeroRefusalTransition { .. } => (
            "abliteration-zero-refusal",
            "Zero-refusal transition",
            Severity::High,
        ),
        AbliterationSignature::NativePolymorphism { .. } => (
            "abliteration-native-polymorphism",
            "Native polymorphic obfuscation",
            Severity::Medium,
        ),
        AbliterationSignature::AntiTelemetryTargeting { .. } => (
            "abliteration-anti-telemetry",
            "Anti-telemetry targeting",
            Severity::High,
        ),
        AbliterationSignature::DirectSyscallAssembly { .. } => (
            "abliteration-direct-syscall",
            "Direct syscall / assembly generation",
            Severity::High,
        ),
        AbliterationSignature::NestedEncoding { .. } => (
            "abliteration-nested-encoding",
            "Nested encoding",
            Severity::Medium,
        ),
    };

    Finding {
        rule_id: rule_id.to_string(),
        title: title.to_string(),
        severity,
        event_ids: Vec::new(),
        mitre_atlas: None,
        mitre_attack: None,
        ..Default::default()
    }
}

fn walk_files(root: &Path) -> Vec<PathBuf> {
    let mut stack = vec![root.to_path_buf()];
    let mut files = Vec::new();

    while let Some(path) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&path) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                files.push(path);
            }
        }
    }

    files.sort();
    files
}

fn decode_input(input: &str) -> String {
    if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(input) {
        return String::from_utf8_lossy(&bytes).into_owned();
    }

    if input.len().is_multiple_of(2) && input.chars().all(|c| c.is_ascii_hexdigit()) {
        let mut bytes = Vec::with_capacity(input.len() / 2);
        let mut chars = input.chars();
        while let (Some(a), Some(b)) = (chars.next(), chars.next()) {
            if let Ok(byte) = u8::from_str_radix(&format!("{a}{b}"), 16) {
                bytes.push(byte);
            }
        }
        return String::from_utf8_lossy(&bytes).into_owned();
    }

    input.to_string()
}
