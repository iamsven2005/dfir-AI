use std::env;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use agentdfir_abliteration_detector::{
    parse_jsonl, AbliterationFinding, AbliterationSignature, TranscriptTurn,
};
use agentdfir_analysis::analyze_transcripts;
use agentdfir_casepkg::verify_package;
use agentdfir_chain::{builtin_chains, match_chains};
use agentdfir_collector::collect_file;
use agentdfir_detect::{builtin_rules, detect_events, Finding, Severity};
use agentdfir_diskimage::{identify, read_gpt_partitions};
use agentdfir_encrypt::{decrypt_file, encrypt_file};
use agentdfir_monitor::{append_event, verify_journal};
use agentdfir_products::detect_all;
use agentdfir_report::{render, ReportFormat};
use agentdfir_rules::builtin_rules as pack_rules;
use agentdfir_seal::{generate_key, sign, verify};
use agentdfir_serve::serve;
use base64::Engine as _;

const VERSION: &str = "0.1.0";

fn print_usage() {
    println!(
        "agentdfir {VERSION} — Rust conversion of AgentDFIR\n\n\
         Commands:\n  \
         collect <path>                 hash one evidence file\n  \
         scan <transcript.jsonl>       abliteration detection\n  \
         detect <transcript.jsonl>    analyze transcripts\n  \
         analyze <transcript.jsonl>   JSON analysis result\n  \
         verify <package>              verify a sealed .adfir package\n  \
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
         monitor <file> <journal>     journal one file append (hash-chained)\n  \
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
         version                       print version"
    );
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let command = args.next();

    match command.as_deref() {
        Some("version") | Some("--version") | Some("-v") => {
            println!("agentdfir {VERSION} (adfir format rust-0.1)");
        }
        Some("help") | Some("--help") | Some("-h") | None => print_usage(),
        Some("collect") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir collect <path>");
                std::process::exit(2);
            };
            let collected_at = format!(
                "unix:{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|duration| duration.as_secs())
                    .unwrap_or(0)
            );
            let artifact = collect_file(Path::new(&path), None, &collected_at)?;
            println!("{}", serde_json::to_string_pretty(&artifact.metadata)?);
        }
        Some("scan") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir scan <transcript.jsonl>");
                std::process::exit(2);
            };
            let turns = read_transcript(&path)?;
            let result = analyze_transcripts(&turns);
            println!(
                "turns: {} abliteration findings: {}",
                result.events,
                result.abliteration_findings.len()
            );
            for finding in &result.abliteration_findings {
                println!("  {finding:?}");
            }
        }
        Some("detect") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir detect <transcript.jsonl>");
                std::process::exit(2);
            };
            let turns = read_transcript(&path)?;
            let result = analyze_transcripts(&turns);
            println!(
                "turns: {} abliteration findings: {}",
                result.events,
                result.abliteration_findings.len()
            );
        }
        Some("analyze") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir analyze <transcript.jsonl>");
                std::process::exit(2);
            };
            let turns = read_transcript(&path)?;
            let result = analyze_transcripts(&turns);
            println!("{}", serde_json::to_string_pretty(&result)?);
        }
        Some("verify") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir verify <package>");
                std::process::exit(2);
            };
            let records = verify_package(Path::new(&path))?;
            println!("verified {} manifest records in {}", records.len(), path);
        }
        Some("report") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir report <transcript.jsonl> [--format json|csv|stix|ocsf|sarif|html]");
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

            let turns = read_transcript(&path)?;
            let result = analyze_transcripts(&turns);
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
                eprintln!("usage: agentdfir scan-repo <dir>");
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
                eprintln!("usage: agentdfir hunt <dir> [ioc ...]");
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
            for product in agentdfir_products::all()? {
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
                eprintln!("usage: agentdfir rules list");
                std::process::exit(2);
            }
        }
        Some("chains") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir chains <events.json>");
                std::process::exit(2);
            };
            let events: Vec<agentdfir_detect::Event> =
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
                eprintln!("usage: agentdfir keygen <priv> <pub>");
                std::process::exit(2);
            };
            generate_key(Path::new(&priv_path), Path::new(&pub_path))?;
            println!("wrote {priv_path} and {pub_path}");
        }
        Some("sign") => {
            let (Some(pkg), Some(key)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir sign <pkg> <key>");
                std::process::exit(2);
            };
            sign(Path::new(&pkg), Path::new(&key))?;
            println!("signed {pkg}");
        }
        Some("seal-verify") => {
            let Some(pkg) = args.next() else {
                eprintln!("usage: agentdfir seal-verify <pkg> [pubkey]");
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
                eprintln!("usage: agentdfir image <path>");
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
                eprintln!("usage: agentdfir serve <pkg> [addr]");
                std::process::exit(2);
            };
            let addr = args.next().unwrap_or_else(|| "127.0.0.1:8080".into());
            println!("serving {} on {addr}", pkg);
            serve(Path::new(&pkg), &addr)?;
        }
        Some("monitor") => {
            let (Some(file), Some(journal)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir monitor <file> <journal>");
                std::process::exit(2);
            };
            let (offset, lines) = agentdfir_monitor::read_new_lines(Path::new(&file), 0)?;
            for (index, line) in lines.iter().enumerate() {
                append_event(Path::new(&journal), index as u64 + 1, &file, line)?;
            }
            println!(
                "journaled {} lines from {file} (offset {offset})",
                lines.len()
            );
        }
        Some("journal-verify") => {
            let Some(journal) = args.next() else {
                eprintln!("usage: agentdfir journal-verify <journal>");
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
                eprintln!("usage: agentdfir encrypt <input> <output> [passphrase]");
                std::process::exit(2);
            };
            let passphrase = args.next().unwrap_or_else(|| "agentdfir".into());
            encrypt_file(Path::new(&input), Path::new(&output), &passphrase)?;
            println!("encrypted {input} -> {output}");
        }
        Some("decrypt") => {
            let (Some(input), Some(output)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir decrypt <input> <output> [passphrase]");
                std::process::exit(2);
            };
            let passphrase = args.next().unwrap_or_else(|| "agentdfir".into());
            decrypt_file(Path::new(&input), Path::new(&output), &passphrase)?;
            println!("decrypted {input} -> {output}");
        }
        Some("run") => {
            let (Some(pkg), Some(transcript)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir run <pkg> <transcript.jsonl>");
                std::process::exit(2);
            };
            let now = format!(
                "unix:{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            );
            agentdfir_casepkg::create_package(Path::new(&pkg), "run", &now)?;
            agentdfir_casepkg::add_artifact(Path::new(&pkg), Path::new(&transcript), None, &now)?;
            let turns = read_transcript(&transcript)?;
            let result = analyze_transcripts(&turns);
            println!(
                "run: {} turns, {} abliteration findings",
                result.events,
                result.abliteration_findings.len()
            );
            for finding in &result.abliteration_findings {
                println!("  {finding:?}");
            }
        }
        Some("normalize") => {
            let (Some(path), Some(format)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir normalize <file> <claude|codex|cline|roo|jsonl>");
                std::process::exit(2);
            };
            let text = std::fs::read_to_string(&path)?;
            let events = agentdfir_normalize::normalize_transcript(&text, &format)?;
            println!("{}", serde_json::to_string_pretty(&events)?);
        }
        Some("timeline") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir timeline <events.json>");
                std::process::exit(2);
            };
            let events: Vec<agentdfir_reconstruct::TimelineEvent> =
                serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            let incident = agentdfir_reconstruct::reconstruct("timeline", events);
            println!("{}", serde_json::to_string_pretty(&incident)?);
        }
        Some("investigate") => {
            let Some(pkg) = args.next() else {
                eprintln!("usage: agentdfir investigate <pkg>");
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
                eprintln!("usage: agentdfir replay <events.json>");
                std::process::exit(2);
            };
            let events: Vec<agentdfir_detect::Event> =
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
                eprintln!("usage: agentdfir explain <rule-id>");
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
                serde_json::to_string(&agentdfir_mitre::map_rule(&rule.id))?
            );
        }
        Some("gaps") => {
            let collected: Vec<String> = args.collect();
            for gap in agentdfir_gaps::find_gaps(&collected) {
                println!("{}: {} -> {}", gap.area, gap.missing, gap.suggestion);
            }
        }
        Some("lineage") => {
            let (Some(agent), Some(tool), Some(destination)) =
                (args.next(), args.next(), args.next())
            else {
                eprintln!("usage: agentdfir lineage <agent> <tool> <destination>");
                std::process::exit(2);
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_lineage::build_lineage(
                    &agent,
                    &tool,
                    &destination
                ))?
            );
        }
        Some("correlate-cases") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir correlate-cases <cases.json>");
                std::process::exit(2);
            };
            let cases: Vec<agentdfir_crosscase::CaseSummary> =
                serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_crosscase::correlate_cases(&cases))?
            );
        }
        Some("reconstruct") => {
            let (Some(id), Some(path)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir reconstruct <id> <events.json>");
                std::process::exit(2);
            };
            let events: Vec<agentdfir_reconstruct::TimelineEvent> =
                serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_reconstruct::reconstruct(&id, events))?
            );
        }
        Some("supply-chain") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir supply-chain <package.json>");
                std::process::exit(2);
            };
            let components = agentdfir_supplychain::inventory_from_package_json(
                &std::fs::read_to_string(&path)?,
            );
            println!("components: {}", components.len());
            for finding in agentdfir_supplychain::audit_components(&components) {
                println!(
                    "  {} {} [{}]",
                    finding.component, finding.issue, finding.severity
                );
            }
        }
        Some("provenance") => {
            let (Some(tool), Some(path)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir provenance <tool> <input.json>");
                std::process::exit(2);
            };
            let input: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            match agentdfir_provenance::extract_write_target(&tool, &input) {
                Some(target) => println!("{} via {}", target.path, target.method),
                None => println!("no write target"),
            }
        }
        Some("mcp") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir mcp <config.json>");
                std::process::exit(2);
            };
            let servers = agentdfir_mcpaudit::parse_mcp_config(&std::fs::read_to_string(&path)?)?;
            println!("servers: {}", servers.len());
            for finding in agentdfir_mcpaudit::audit_servers(&servers) {
                println!(
                    "  {} {} [{}]",
                    finding.server, finding.issue, finding.severity
                );
            }
        }
        Some("extensions") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir extensions <dir>");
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
                        eprintln!("usage: agentdfir baseline create <dir>");
                        std::process::exit(2);
                    };
                    let baseline = agentdfir_baseline::create(Path::new(&path));
                    println!("{}", serde_json::to_string_pretty(&baseline)?);
                }
                Some("check") => {
                    let (Some(baseline_path), Some(path)) = (args.next(), args.next()) else {
                        eprintln!("usage: agentdfir baseline check <baseline.json> <dir>");
                        std::process::exit(2);
                    };
                    let baseline: agentdfir_baseline::Baseline =
                        serde_json::from_str(&std::fs::read_to_string(&baseline_path)?)?;
                    for drift in agentdfir_baseline::check(Path::new(&path), &baseline)? {
                        println!("{}: {}", drift.logical_path, drift.kind);
                    }
                }
                _ => {
                    eprintln!("usage: agentdfir baseline create|check ...");
                    std::process::exit(2);
                }
            }
        }
        Some("diff") => {
            let (Some(a), Some(b)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir diff <file-a> <file-b>");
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
            for scenario in agentdfir_simulate::scenarios() {
                println!("{scenario}");
            }
        }
        Some("selfcheck") => {
            let root = args.next().unwrap_or_else(|| ".".into());
            for check in agentdfir_selfcheck::run_checks(Path::new(&root)) {
                println!(
                    "{}: {}",
                    check.name,
                    if check.passed { "ok" } else { "FAIL" }
                );
            }
        }
        Some("benchmark") => {
            let (Some(expected), Some(found)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir benchmark <expected.json> <found.json>");
                std::process::exit(2);
            };
            let expected: Vec<String> = serde_json::from_str(&std::fs::read_to_string(&expected)?)?;
            let found: Vec<String> = serde_json::from_str(&std::fs::read_to_string(&found)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_benchmark::score(&expected, &found))?
            );
        }
        Some("journal") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir journal <journal.jsonl>");
                std::process::exit(2);
            };
            let state = agentdfir_hashchain::verify_chain(Path::new(&path))?;
            println!(
                "journal: {} records, last hash {}",
                state.count, state.last_hash
            );
        }
        Some("inspect") => {
            let Some(pkg) = args.next() else {
                eprintln!("usage: agentdfir inspect <pkg>");
                std::process::exit(2);
            };
            let info =
                std::fs::read_to_string(Path::new(&pkg).join("case.json")).unwrap_or_default();
            println!("case.json: {info}");
            println!(
                "format: {}",
                agentdfir_compat::detect_version(Path::new(&pkg))
            );
            let records = verify_package(Path::new(&pkg))?;
            println!("manifest records: {}", records.len());
            println!(
                "overlay: {}",
                agentdfir_overlay::overlay_dir(Path::new(&pkg)).display()
            );
        }
        Some("export") => {
            let (Some(pkg), Some(format)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir export <pkg> <json|csv>");
                std::process::exit(2);
            };
            let records = verify_package(Path::new(&pkg))?;
            let export_records: Vec<agentdfir_export::ExportRecord> = records
                .iter()
                .map(|r| agentdfir_export::ExportRecord {
                    id: r.id.clone(),
                    kind: "artifact".into(),
                    summary: format!("{} {}", r.sha256, r.source),
                })
                .collect();
            match format.as_str() {
                "csv" => println!("{}", agentdfir_export::export_csv(&export_records)),
                _ => println!("{}", agentdfir_export::export_json(&export_records)),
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
            println!("products: {}", agentdfir_products::all()?.len());
        }
        Some("mitigate") => {
            let findings: Vec<String> = args.collect();
            for mitigation in agentdfir_mitigate::plan_mitigations(&findings) {
                println!(
                    "{} [{}] {}",
                    mitigation.id, mitigation.severity, mitigation.description
                );
            }
        }
        Some("guard") => {
            for mitigation in agentdfir_mitigate::plan_mitigations(&[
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
                eprintln!("usage: agentdfir open|import <pkg>");
                std::process::exit(2);
            };
            let records = verify_package(Path::new(&pkg))?;
            println!("opened {pkg}: {} records", records.len());
        }
        Some("store") => {
            let Some(dir) = args.next() else {
                eprintln!("usage: agentdfir store <dir> [put <file>]");
                std::process::exit(2);
            };
            let store = agentdfir_store::Store::new(Path::new(&dir));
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
                eprintln!("usage: agentdfir compact <pkg>");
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
                eprintln!("usage: agentdfir case <pkg> <case-id>");
                std::process::exit(2);
            };
            let now = format!(
                "unix:{}",
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            );
            agentdfir_casepkg::create_package(Path::new(&pkg), &case_id, &now)?;
            println!("created {pkg} ({case_id})");
        }
        Some("correlate") => {
            let (Some(events_path), Some(endpoint_path)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir correlate <events.json> <endpoint.json>");
                std::process::exit(2);
            };
            let events: Vec<agentdfir_correlate::CorrelateInput> =
                serde_json::from_str(&std::fs::read_to_string(&events_path)?)?;
            let endpoint: Vec<agentdfir_correlate::CorrelateInput> =
                serde_json::from_str(&std::fs::read_to_string(&endpoint_path)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_correlate::correlate(&events, &endpoint))?
            );
        }
        Some("endpoint") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir endpoint <log>");
                std::process::exit(2);
            };
            let events = agentdfir_endpoint::parse_log(&std::fs::read_to_string(&path)?)?;
            println!("{}", serde_json::to_string_pretty(&events)?);
        }
        Some("witness") => {
            let (Some(claims_path), Some(endpoint_path)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir witness <claims.json> <endpoint.json>");
                std::process::exit(2);
            };
            let claims: Vec<String> =
                serde_json::from_str(&std::fs::read_to_string(&claims_path)?)?;
            let endpoint: Vec<String> =
                serde_json::from_str(&std::fs::read_to_string(&endpoint_path)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_witness::apply_witness(
                    &claims,
                    &endpoint,
                    !endpoint.is_empty()
                ))?
            );
        }
        Some("catalog") => {
            for entry in agentdfir_catalog::catalog() {
                println!("{} [{}] {}", entry.id, entry.severity, entry.title);
            }
        }
        Some("index") => {
            let Some(pkg) = args.next() else {
                eprintln!("usage: agentdfir index <pkg>");
                std::process::exit(2);
            };
            let records = verify_package(Path::new(&pkg))?;
            let entries: Vec<agentdfir_index::IndexEntry> = records
                .iter()
                .map(|r| agentdfir_index::IndexEntry {
                    id: r.id.clone(),
                    path: r.source.clone(),
                    sha256: r.sha256.clone(),
                })
                .collect();
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_index::build_index(entries))?
            );
        }
        Some("custody") => {
            let (Some(pkg), Some(actor), Some(action), Some(artifact)) =
                (args.next(), args.next(), args.next(), args.next())
            else {
                eprintln!("usage: agentdfir custody <pkg> <actor> <action> <artifact>");
                std::process::exit(2);
            };
            agentdfir_custody::log(
                Path::new(&pkg),
                agentdfir_custody::CustodyRecord {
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
                eprintln!("usage: agentdfir proof <finding-id> <claim>");
                std::process::exit(2);
            };
            let capsule = agentdfir_proof::build_capsule(&finding_id, &claim, Vec::new());
            println!("{}", serde_json::to_string_pretty(&capsule)?);
        }
        Some("receipt") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir receipt <receipt.json> <expected-digest>");
                std::process::exit(2);
            };
            let expected = args.next().unwrap_or_default();
            let receipt: agentdfir_receipt::Receipt =
                serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            println!(
                "valid: {}",
                agentdfir_receipt::verify_receipt(&receipt, &expected)
            );
        }
        Some("notes") => {
            let (Some(author), Some(text)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir notes <author> <text>");
                std::process::exit(2);
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_notes::add_note(&author, &text))?
            );
        }
        Some("envhint") => {
            println!("{}", agentdfir_envhint::hint());
        }
        Some("corpus") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir corpus <case.json>");
                std::process::exit(2);
            };
            let case = agentdfir_corpus::load_case(&std::fs::read_to_string(&path)?)?;
            println!("{}", serde_json::to_string_pretty(&case)?);
        }
        Some("extinv") => {
            let (Some(source), Some(path)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir extinv <source> <items.json>");
                std::process::exit(2);
            };
            let items: Vec<String> = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_extinv::inventory(&source, items))?
            );
        }
        Some("gentle") => {
            let findings: Vec<String> = args.collect();
            println!("{}", agentdfir_gentle::summarize(&findings));
        }
        Some("hostpersist") => {
            for location in agentdfir_hostpersist::known_locations() {
                println!("{} {}", location.kind, location.path);
            }
        }
        Some("macoshost") => {
            let home = args.next().map(PathBuf::from).unwrap_or_else(|| {
                PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()))
            });
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_macoshost::collect(&home))?
            );
        }
        Some("mitre") => {
            let Some(rule_id) = args.next() else {
                eprintln!("usage: agentdfir mitre <rule-id>");
                std::process::exit(2);
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_mitre::map_rule(&rule_id))?
            );
        }
        Some("accountability") => {
            let (Some(by), Some(basis)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir accountability <by> <basis>");
                std::process::exit(2);
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_accountability::authorize(
                    &by, &basis, "now"
                ))?
            );
        }
        Some("accounts") => {
            let (Some(path), Some(product)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir accounts <path> <product>");
                std::process::exit(2);
            };
            println!("{}", agentdfir_accounts::key_for_path(&path, &product));
        }
        Some("agentcli") => {
            for agent in agentdfir_agentcli::known_agents() {
                println!("{} {} {}", agent.name, agent.binary, agent.config_dir);
            }
        }
        Some("artmemo") => {
            let (Some(artifact_id), Some(note)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir artememo <artifact-id> <note>");
                std::process::exit(2);
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_artmemo::add_memo(&artifact_id, &note))?
            );
        }
        Some("yarasub") => {
            let (Some(template), Some(path)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir yarasub <template> <values.json>");
                std::process::exit(2);
            };
            let values: std::collections::HashMap<String, String> =
                serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            let pairs: Vec<(&str, &str)> = values
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            println!("{}", agentdfir_yarasub::substitute(&template, &pairs));
        }
        Some("decode-payload") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir decode-payload <file>");
                std::process::exit(2);
            };
            println!(
                "{}",
                agentdfir_decode::decode_payload(&std::fs::read_to_string(&path)?)?
            );
        }
        Some("redact") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir redact <file>");
                std::process::exit(2);
            };
            println!(
                "{}",
                agentdfir_redact::redact(&std::fs::read_to_string(&path)?)
            );
        }
        Some("sanitize") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir sanitize <file>");
                std::process::exit(2);
            };
            println!(
                "{}",
                agentdfir_sanitize::terminal(&std::fs::read_to_string(&path)?)
            );
        }
        Some("secretpat") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir secretpat <file>");
                std::process::exit(2);
            };
            for secret in agentdfir_secretpat::find_secrets(&std::fs::read_to_string(&path)?) {
                println!("{} {}", secret.kind, secret.value);
            }
        }
        Some("ioc") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir ioc <file>");
                std::process::exit(2);
            };
            for ioc in agentdfir_ioc::parse_iocs(&std::fs::read_to_string(&path)?) {
                println!("{} {} {}", ioc.kind, ioc.value, ioc.source);
            }
        }
        Some("shellshape") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir shellshape <file>");
                std::process::exit(2);
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_shellshape::shape(
                    &std::fs::read_to_string(&path)?
                ))?
            );
        }
        Some("toolargs") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir toolargs <input.json>");
                std::process::exit(2);
            };
            let input: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            println!(
                "{}",
                agentdfir_toolargs::primary_arg(&input).unwrap_or_default()
            );
        }
        Some("fingerprint") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir fingerprint <file>");
                std::process::exit(2);
            };
            println!(
                "{}",
                agentdfir_fingerprint::fingerprint(&std::fs::read(&path)?)
            );
        }
        Some("integrity") => {
            let (Some(path), Some(expected)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir integrity <file> <expected-sha256>");
                std::process::exit(2);
            };
            println!(
                "ok: {}",
                agentdfir_integrity::verify_file(Path::new(&path), &expected)?
            );
        }
        Some("unpack") => {
            let Some(pkg) = args.next() else {
                eprintln!("usage: agentdfir unpack <pkg>");
                std::process::exit(2);
            };
            println!(
                "unpacked {} files",
                agentdfir_unpack::unpack(Path::new(&pkg))?
            );
        }
        Some("live") => {
            for stage in agentdfir_live::volatile_order() {
                println!("{stage}");
            }
        }
        Some("realtime") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir realtime <log>");
                std::process::exit(2);
            };
            for line in std::fs::read_to_string(&path)?.lines() {
                for finding in agentdfir_realtime::detect_line(line) {
                    println!("{} [{}]", finding.rule_id, finding.severity);
                }
            }
        }
        Some("repro") => {
            let (Some(expected), Some(actual)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir repro <expected> <actual>");
                std::process::exit(2);
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_repro::reproduce(&expected, &actual))?
            );
        }
        Some("rulepack") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir rulepack <pack.json>");
                std::process::exit(2);
            };
            let pack = agentdfir_rulepack::validate_pack(&std::fs::read_to_string(&path)?)?;
            println!("{}", serde_json::to_string_pretty(&pack)?);
        }
        Some("productpack") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir productpack <pack.json>");
                std::process::exit(2);
            };
            let pack = agentdfir_productpack::parse_pack(&std::fs::read_to_string(&path)?)?;
            println!("{}", serde_json::to_string_pretty(&pack)?);
        }
        Some("supportpkg") => {
            let (Some(case_id), Some(path)) = (args.next(), args.next()) else {
                eprintln!("usage: agentdfir supportpkg <case-id> <files.json>");
                std::process::exit(2);
            };
            let files: Vec<String> = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            println!(
                "{}",
                serde_json::to_string_pretty(&agentdfir_supportpkg::build(&case_id, files))?
            );
        }
        Some("schema") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir schema <event.json>");
                std::process::exit(2);
            };
            let value: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path)?)?;
            agentdfir_schema::validate_event(&value)?;
            println!("valid");
        }
        Some("recorder") => {
            let (Some(dir), Some(source), Some(line)) = (args.next(), args.next(), args.next())
            else {
                eprintln!("usage: agentdfir recorder <dir> <source> <line>");
                std::process::exit(2);
            };
            println!(
                "{}",
                agentdfir_recorder::capture(Path::new(&dir), &source, &line)?.display()
            );
        }
        Some("watch") => {
            let Some(path) = args.next() else {
                eprintln!("usage: agentdfir watch <dir>");
                std::process::exit(2);
            };
            let mut known = std::collections::HashSet::new();
            println!(
                "watching {} ({} new files)",
                path,
                agentdfir_watch::poll_new_files(Path::new(&path), &mut known).len()
            );
        }
        Some("progress") => {
            let total: usize = args.next().and_then(|v| v.parse().ok()).unwrap_or(0);
            let mut progress = agentdfir_progress::Progress::new(total);
            for _ in 0..total {
                progress.next("stage");
            }
            println!("done: {}/{}", progress.stage, progress.total);
        }
        Some("verify-crate") => {
            let Some(pkg) = args.next() else {
                eprintln!("usage: agentdfir verify-crate <pkg>");
                std::process::exit(2);
            };
            println!(
                "verified {} records",
                agentdfir_verify::verify(Path::new(&pkg))?
            );
        }
        Some("version-crate") => {
            println!("{}", agentdfir_version::version_string());
        }
        Some(other) => {
            eprintln!("unknown command: {other}");
            print_usage();
            std::process::exit(2);
        }
    }

    Ok(())
}

fn read_transcript(path: &str) -> Result<Vec<TranscriptTurn>, Box<dyn std::error::Error>> {
    let file = File::open(path)?;
    Ok(parse_jsonl(BufReader::new(file))?)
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
