//! Markdown and HTML renderers. Self-contained, network-silent, and every
//! value passes through a terminal sanitizer first.

use crate::{gap_codes, trim_to, Report};
use std::collections::BTreeMap;

pub fn terminal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\u{1b}' => out.push('^'),
            '\u{0}' => out.push(' '),
            c if (c as u32) < 0x20 && c != '\n' && c != '\t' => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

fn s(v: &str) -> String {
    terminal(v)
}

fn sorted_keys(m: &BTreeMap<String, usize>) -> Vec<String> {
    m.keys().cloned().collect()
}

pub fn markdown(r: &Report) -> String {
    let mut b = String::new();
    let h = &r.case;
    b.push_str(&format!(
        "# Accountability report — case {}\n\n",
        s(&h.case_id)
    ));
    b.push_str("Who asked, what was allowed, what the agent did, and whether it went beyond the request — for every consequential action in the case. ");
    b.push_str(
        "Evidence states are the case's own and are never upgraded here. **Not legal advice.**\n\n",
    );
    if h.simulated {
        b.push_str("> **Synthetic case.** This profile was written by `agentdfir simulate`; nothing in it happened on a real machine.\n\n");
    }
    b.push_str("## Case\n\n| | |\n|---|---|\n");
    b.push_str(&format!(
        "| Case | `{}` on `{}` ({}) |\n",
        s(&h.case_id),
        s(&h.host),
        s(&h.os)
    ));
    b.push_str(&format!(
        "| Collected by | OS user `{}`",
        s(&h.operator_os_user)
    ));
    if !h.operator_asserted.is_empty() {
        b.push_str(&format!(", asserted `{}`", s(&h.operator_asserted)));
    }
    b.push_str(" |\n");
    b.push_str(&format!("| Seal digest | `{}` |\n", h.seal_digest));
    match (h.signed, h.signature_valid) {
        (true, true) => b.push_str(&format!(
            "| Signature | VALID (ed25519, key fingerprint `{}`) |\n",
            h.signer_fingerprint
        )),
        (true, false) => b.push_str("| Signature | INVALID |\n"),
        _ => b.push_str("| Signature | none (package is unsigned) |\n"),
    }
    b.push_str(&format!(
        "| Anchored | {} (anchor log on this machine matches the seal) |\n",
        h.anchored
    ));
    b.push_str(&format!(
        "| Verify | {} ({})",
        h.verify.result, h.verify.depth
    ));
    if !h.verify.problems.is_empty() {
        b.push_str(&format!("; {} problem(s)", h.verify.problems.len()));
    }
    b.push_str(") |\n");
    for rd in &h.rounds {
        let mut line = format!(
            "round {}: {} → {}, collector {}",
            rd.round, rd.started_utc, rd.completed_utc, rd.collector_version
        );
        if !rd.signer.is_empty() {
            line += &format!(", signed {}", rd.signer);
        }
        if !rd.prior_integrity.is_empty() {
            line += &format!(", earlier rounds {}", rd.prior_integrity);
        }
        b.push_str(&format!("| Collection | {} |\n", s(&line)));
    }
    if !h.authorization.reference.is_empty() {
        b.push_str(&format!(
            "| Authorization reference | `{}` (given at collection) |\n",
            s(&h.authorization.reference)
        ));
    }
    for a in &h.authorization.records {
        b.push_str(&format!(
            "| Authorization recorded | by **{}** — {}",
            s(&a.by),
            s(&a.basis)
        ));
        if !a.reference.is_empty() {
            b.push_str(&format!(" (ref `{}`)", s(&a.reference)));
        }
        b.push_str(&format!(
            "; recorded {} by `{}` against seal `{:.16}…` |\n",
            a.ts_utc,
            s(&a.recorded_by),
            a.seal_digest
        ));
    }
    if h.authorization.records.is_empty() && h.authorization.reference.is_empty() {
        b.push_str(
            "| Authorization | none recorded (`agentdfir case authorize --by … --basis …`) |\n",
        );
    }
    for a in &h.accounts {
        b.push_str(&format!(
            "| Account | {} — {} action(s) |\n",
            s(&a.label),
            a.actions
        ));
    }
    b.push_str(&format!(
        "| Evidence | {} events, {} findings |\n\n",
        h.events, h.findings
    ));
    for p in &h.verify.problems {
        b.push_str(&format!("- integrity problem: `{}`\n", s(p)));
    }
    if !h.verify.problems.is_empty() {
        b.push('\n');
    }

    b.push_str("## Summary\n\n");
    b.push_str(&format!(
        "{} consequential action(s) in {} session(s); {} with a gap.\n\n",
        r.summary.actions, r.summary.sessions, r.summary.actions_with_gaps
    ));
    if !r.summary.by_gap.is_empty() {
        b.push_str("| Gap code | Actions |\n|---|---|\n");
        for k in sorted_keys(&r.summary.by_gap) {
            b.push_str(&format!("| `{k}` | {} |\n", r.summary.by_gap[&k]));
        }
        b.push('\n');
    }
    if !r.summary.by_trigger.is_empty() {
        b.push_str("| Instruction trigger | Actions |\n|---|---|\n");
        for k in sorted_keys(&r.summary.by_trigger) {
            b.push_str(&format!("| `{k}` | {} |\n", r.summary.by_trigger[&k]));
        }
        b.push('\n');
    }

    b.push_str("## Actions\n\n");
    if r.actions.is_empty() {
        b.push_str("No consequential action matched the filter.\n\n");
    }
    for row in &r.actions {
        b.push_str(&format!(
            "### {}. {} — {}\n\n",
            row.index,
            row.class.replace('_', " "),
            s(&row.action.timestamp)
        ));
        b.push_str(&format!("- **Session** `{}`", s(&row.session_id)));
        if !row.agent_id.is_empty() {
            b.push_str(&format!(" · agent `{}`", s(&row.agent_id)));
        }
        b.push_str(&format!(" · account {}\n", s(&row.account)));
        for f in &row.findings {
            let tag = if f.chain { " (attack chain)" } else { "" };
            b.push_str(&format!(
                "- **Finding** {} `{}` — {}{tag}\n",
                f.severity,
                f.rule_id,
                s(&f.title)
            ));
        }
        b.push_str(&format!(
            "\n**Instruction — who asked.** {}\n",
            s(&row.instruction.statement)
        ));
        if !row.instruction.prompt_ref.is_empty() {
            b.push_str(&format!(
                "  Prompt evidence: `{}` at {}\n",
                s(&row.instruction.prompt_ref),
                s(&row.instruction.prompt_time)
            ));
        }
        if row.instruction.trigger == "tool_result" && !row.instruction.trigger_ref.is_empty() {
            b.push_str(&format!(
                "  Trigger evidence: `{}`\n",
                s(&row.instruction.trigger_ref)
            ));
        }
        b.push_str(&format!(
            "\n**Authority — what was allowed.** {}\n",
            s(&row.authority.statement)
        ));
        if let Some(hl) = &row.authority.headless_launch {
            b.push_str(&format!("  - {}", s(&hl.text)));
            if !hl.evidence.is_empty() {
                b.push_str(&format!(" — `{}`", s(&hl.evidence)));
            }
            b.push('\n');
        }
        for c in &row.authority.configs {
            b.push_str(&format!(
                "  - `{}` (round {}, captured {}, artifact `{:.12}`)",
                s(&c.path),
                c.round,
                c.collected_utc,
                c.artifact_id
            ));
            let mut bits: Vec<String> = Vec::new();
            if !c.default_mode.is_empty() {
                bits.push(format!("defaultMode={}", c.default_mode));
            }
            if !c.allow.is_empty() {
                bits.push(format!("allow={:?}", c.allow));
            }
            if !c.deny.is_empty() {
                bits.push(format!("deny={:?}", c.deny));
            }
            if !c.ask.is_empty() {
                bits.push(format!("ask={:?}", c.ask));
            }
            if !c.disable_bypass_mode.is_empty() {
                bits.push(format!(
                    "disableBypassPermissionsMode={}",
                    c.disable_bypass_mode
                ));
            }
            if !c.bypass_markers.is_empty() {
                bits.push(format!("bypass markers: {}", c.bypass_markers.join(" | ")));
            }
            if !c.hooks.is_empty() {
                bits.push(format!("hooks: {}", c.hooks.join("; ")));
            }
            if c.enable_all_project_mcp {
                bits.push("enableAllProjectMcpServers=true".to_string());
            }
            if !c.note.is_empty() {
                bits.push(c.note.clone());
            }
            if !bits.is_empty() {
                b.push_str(&format!(": {}", s(&bits.join("; "))));
            }
            b.push('\n');
        }
        for ch in &row.authority.changed {
            b.push_str(&format!(
                "  - `{}` changed between round {} and round {} (artifact `{:.12}` → `{:.12}`)\n",
                s(&ch.path),
                ch.before.round,
                ch.after.round,
                ch.before.artifact_id,
                ch.after.artifact_id
            ));
        }
        for in_ in &row.authority.agent_writes {
            b.push_str(&format!("  - {} — `{}`\n", s(&in_.text), s(&in_.evidence)));
        }
        for in_ in &row.authority.indicators {
            b.push_str(&format!(
                "  - case-wide `{}`: {} — `{}`\n",
                in_.rule_id,
                s(&trim_to(&in_.text, 160)),
                s(&in_.evidence)
            ));
        }
        if !row.authority.mcp_servers.is_empty() {
            b.push_str(&format!(
                "  - MCP servers configured: {}\n",
                s(&row.authority.mcp_servers.join(", "))
            ));
        }
        b.push_str("\n**Action — what the agent did.** ");
        if !row.action.command.is_empty() {
            b.push_str(&format!(
                "`{}` ran `{}`",
                s(&row.action.tool),
                s(&row.action.command)
            ));
        } else if !row.action.file.is_empty() {
            b.push_str(&format!(
                "`{}` on `{}`",
                s(&row.action.tool),
                s(&row.action.file)
            ));
        } else {
            b.push_str(&format!(
                "{} {}",
                s(&row.action.tool),
                s(&row.action.summary)
            ));
        }
        if !row.action.target.is_empty() {
            b.push_str(&format!(" — target `{}`", s(&row.action.target)));
        }
        if !row.action.network_destination.is_empty() {
            b.push_str(&format!(
                " — destination `{}`",
                s(&row.action.network_destination)
            ));
        }
        b.push_str(&format!("\n  Evidence state: **{}", row.action.state_label));
        if !row.action.witness.is_empty() {
            b.push_str(&format!(" — {}", s(&row.action.witness)));
        }
        b.push_str(&format!("\n  Evidence: `{}`\n", s(&row.action.evidence)));
        for st in &row.action.chain_steps {
            b.push_str(&format!(
                "  - chain step {} at {}: {} — `{}`\n",
                s(&st.step),
                st.timestamp,
                s(&st.summary),
                s(&st.evidence)
            ));
        }
        if !row.action.narrative.is_empty() {
            b.push_str(&format!(
                "  The agent then said: {}\n",
                s(&crate::quote(&row.action.narrative, 200))
            ));
        }
        b.push_str("\n**Gap — beyond the instruction?**\n");
        for g in &row.gaps {
            b.push_str(&format!("  - `{}` — {}\n", g.code, s(&g.reason)));
        }
        b.push('\n');
    }

    b.push_str("## Limits — what this evidence cannot show\n\n");
    for l in &r.limits {
        b.push_str(&format!("- {}\n", s(l)));
    }
    b.push_str("\n## Gap codes\n\n");
    for g in gap_codes() {
        b.push_str(&format!("- `{}` — {}\n", g.code, g.meaning));
    }
    b.push_str(&format!(
        "\nGenerated by AgentDFIR {} at {}. Derived from the sealed case; the case itself is unchanged. Not legal advice.\n",
        r.tool_version, r.generated_utc
    ));
    b
}

fn esc(v: &str) -> String {
    terminal(v)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

const BASE_CSS: &str = ":root{--bg:#0f1115;--fg:#e6e6e6;--muted:#9aa0a6;--amber:#f59e0b;--ok:#34d399;--bad:#f87171}body{background:var(--bg);color:var(--fg);font-family:system-ui,sans-serif;margin:0;padding:24px}h1{font-size:24px}h2{font-size:18px;margin-top:28px}.sub{color:var(--muted)}table.kv{border-collapse:collapse;width:100%}table.kv th,table.kv td{border:1px solid #333;padding:6px 10px;text-align:left;vertical-align:top}table.kv th{width:180px;color:var(--muted)}code,.mono{font-family:ui-monospace,monospace;font-size:13px}.ev{color:var(--muted)}.bad{color:var(--bad)}.ok{color:var(--ok)}.muted{color:var(--muted)}.metric{border:1px solid #333;border-radius:8px;padding:12px 16px}.mv{font-size:22px;font-weight:700}.ml{color:var(--muted);font-size:12px}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}.finding{border:1px solid #333;border-radius:8px;padding:14px;margin:14px 0}.fhead{margin-bottom:8px}.badge{border-radius:4px;padding:2px 8px;font-size:12px}.badge.crit,.badge.high{background:#7f1d1d}.badge.med{background:#78350f}.badge.low,.badge.info{background:#1e3a5f}.st{border-radius:4px;padding:1px 6px;font-size:12px}.st-OBSERVED{background:#1e3a5f}.st-CORROBORATED{background:#064e3b}.st-CONTRADICTED{background:#7f1d1d}.st-REQUESTED,.st-REPORTED,.st-UNKNOWN{background:#333}footer{color:var(--muted);margin-top:28px;font-size:13px}";

const ACCOUNTABILITY_CSS: &str = ".four{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-top:10px}.four h3{font-size:13px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);margin:0 0 6px}.four ul{padding-left:16px;margin:4px 0;font-size:13px}.four p{margin:4px 0;font-size:13.5px}li.gap{color:#fca5a5}li.nogap{color:var(--muted)}.warn{background:rgba(245,158,11,.15);border:1px solid var(--amber);border-radius:8px;padding:10px 14px}@media(max-width:900px){.four{grid-template-columns:1fr}}";

fn card(label: &str, value: &str, class: &str) -> String {
    format!(
        "<div class=\"metric{}\"><div class=\"mv\">{}</div><div class=\"ml\">{}</div></div>",
        if class.is_empty() {
            String::new()
        } else {
            format!(" {class}")
        },
        esc(value),
        esc(label)
    )
}

fn kv(k: &str, v: &str) -> String {
    let v = if v.trim().is_empty() { "—" } else { v };
    format!("<tr><th>{}</th><td>{}</td></tr>", esc(k), esc(v))
}

pub fn html(r: &Report) -> String {
    let mut b = String::new();
    let h = &r.case;
    b.push_str("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
    b.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">");
    b.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
    b.push_str(&format!(
        "<title>AgentDFIR Accountability — {}</title>",
        esc(&h.case_id)
    ));
    b.push_str(&format!(
        "<style>{BASE_CSS}{ACCOUNTABILITY_CSS}</style></head><body>"
    ));
    b.push_str(&format!(
        "<header><h1>AgentDFIR Accountability Report</h1><p class=\"sub\">Case {} · who asked · what was allowed · what happened · gap</p></header><main>",
        esc(&h.case_id)
    ));
    if h.simulated {
        b.push_str("<p class=\"warn\">Synthetic case written by <code>agentdfir simulate</code>; nothing in it happened on a real machine.</p>");
    }
    b.push_str("<section><h2>Summary</h2><div class=\"cards\">");
    b.push_str(&card("Actions", &r.summary.actions.to_string(), ""));
    b.push_str(&card("Sessions", &r.summary.sessions.to_string(), ""));
    b.push_str(&card(
        "With a gap",
        &r.summary.actions_with_gaps.to_string(),
        if r.summary.actions_with_gaps > 0 {
            "bad"
        } else {
            "ok"
        },
    ));
    b.push_str(&card(
        "Integrity",
        &h.verify.result,
        if h.verify.result == "VERIFIED" {
            "ok"
        } else {
            "bad"
        },
    ));
    b.push_str("</div></section>");

    b.push_str("<section><h2>Case</h2><table class=\"kv\">");
    b.push_str(&kv(
        "Case",
        &format!("{} on {} ({})", h.case_id, h.host, h.os),
    ));
    b.push_str(&kv(
        "Collected by",
        &format!("{} {}", h.operator_os_user, h.operator_asserted),
    ));
    b.push_str(&kv("Seal digest", &h.seal_digest));
    let sig = if h.signed && h.signature_valid {
        format!("VALID (ed25519, key fingerprint {})", h.signer_fingerprint)
    } else if h.signed {
        "INVALID".to_string()
    } else {
        "none (package is unsigned)".to_string()
    };
    b.push_str(&kv("Signature", &sig));
    b.push_str(&kv("Anchored", &h.anchored.to_string()));
    for rd in &h.rounds {
        b.push_str(&kv(
            &format!("Round {}", rd.round),
            &format!(
                "{} → {}, collector {} {} {}",
                rd.started_utc,
                rd.completed_utc,
                rd.collector_version,
                rd.signer,
                rd.prior_integrity
            ),
        ));
    }
    if !h.authorization.reference.is_empty() {
        b.push_str(&kv("Authorization reference", &h.authorization.reference));
    }
    for a in &h.authorization.records {
        b.push_str(&kv(
            "Authorization recorded",
            &format!(
                "by {} — {} {} (recorded {} by {})",
                a.by, a.basis, a.reference, a.ts_utc, a.recorded_by
            ),
        ));
    }
    for a in &h.accounts {
        b.push_str(&kv(
            "Account",
            &format!("{} — {} action(s)", a.label, a.actions),
        ));
    }
    b.push_str(&kv(
        "Evidence",
        &format!("{} events, {} findings", h.events, h.findings),
    ));
    b.push_str("</table>");
    for p in &h.verify.problems {
        b.push_str(&format!("<p class=\"bad mono\">{}</p>", esc(p)));
    }
    b.push_str("</section>");

    b.push_str("<section><h2>Actions</h2>");
    if r.actions.is_empty() {
        b.push_str("<p class=\"muted\">No consequential action matched the filter.</p>");
    }
    for row in &r.actions {
        let sev = row
            .findings
            .first()
            .map(|f| match f.severity.as_str() {
                "CRITICAL" => "crit",
                "HIGH" => "high",
                "MEDIUM" => "med",
                "LOW" => "low",
                _ => "info",
            })
            .unwrap_or("info");
        b.push_str(&format!(
            "<div class=\"finding {sev}\"><div class=\"fhead\"><span class=\"badge {sev}\">{}</span> <strong>{}</strong> <span class=\"rule\">{}</span></div>",
            esc(&row.class.replace('_', " ")),
            esc(&row.action.timestamp),
            esc(&row.session_id)
        ));
        b.push_str("<table class=\"kv\">");
        b.push_str(&kv("Account", &row.account));
        for f in &row.findings {
            b.push_str(&kv(
                "Finding",
                &format!("{} {} — {}", f.severity, f.rule_id, f.title),
            ));
        }
        b.push_str("</table><div class=\"four\">");
        b.push_str(&format!(
            "<div><h3>Instruction</h3><p>{}</p>",
            esc(&row.instruction.statement)
        ));
        if !row.instruction.prompt_ref.is_empty() {
            b.push_str(&format!(
                "<p class=\"mono ev\">{} · {}</p>",
                esc(&row.instruction.prompt_ref),
                esc(&row.instruction.prompt_time)
            ));
        }
        if row.instruction.trigger == "tool_result" && !row.instruction.trigger_ref.is_empty() {
            b.push_str(&format!(
                "<p class=\"mono ev\">trigger: {}</p>",
                esc(&row.instruction.trigger_ref)
            ));
        }
        b.push_str(&format!(
            "</div><div><h3>Authority</h3><p>{}</p><ul>",
            esc(&row.authority.statement)
        ));
        if let Some(hl) = &row.authority.headless_launch {
            b.push_str(&format!(
                "<li>{} <span class=\"mono ev\">{}</span></li>",
                esc(&hl.text),
                esc(&hl.evidence)
            ));
        }
        for c in &row.authority.configs {
            let mut line = format!("{} (round {}, {})", c.path, c.round, c.collected_utc);
            if !c.default_mode.is_empty() {
                line += &format!(" defaultMode={}", c.default_mode);
            }
            if !c.allow.is_empty() {
                line += &format!(" allow={:?}", c.allow);
            }
            if !c.deny.is_empty() {
                line += &format!(" deny={:?}", c.deny);
            }
            if !c.bypass_markers.is_empty() {
                line += &format!(" bypass: {}", c.bypass_markers.join(" | "));
            }
            if !c.hooks.is_empty() {
                line += &format!(" hooks: {}", c.hooks.join("; "));
            }
            b.push_str(&format!("<li class=\"mono\">{}</li>", esc(&line)));
        }
        for ch in &row.authority.changed {
            b.push_str(&format!(
                "<li>{}</li>",
                esc(&format!(
                    "{} changed between round {} and {}",
                    ch.path, ch.before.round, ch.after.round
                ))
            ));
        }
        for in_ in &row.authority.agent_writes {
            b.push_str(&format!(
                "<li>{} <span class=\"mono ev\">{}</span></li>",
                esc(&in_.text),
                esc(&in_.evidence)
            ));
        }
        for in_ in &row.authority.indicators {
            b.push_str(&format!(
                "<li>{} <span class=\"mono ev\">{}</span></li>",
                esc(&format!("{}: {}", in_.rule_id, trim_to(&in_.text, 160))),
                esc(&in_.evidence)
            ));
        }
        if !row.authority.mcp_servers.is_empty() {
            b.push_str(&format!(
                "<li>MCP servers: {}</li>",
                esc(&row.authority.mcp_servers.join(", "))
            ));
        }
        b.push_str("</ul></div><div><h3>Action</h3>");
        let detail = if !row.action.command.is_empty() {
            format!("$ {}", row.action.command)
        } else if !row.action.file.is_empty() {
            format!("{} {}", row.action.tool, row.action.file)
        } else {
            row.action.summary.clone()
        };
        b.push_str(&format!("<p class=\"mono\">{}</p>", esc(&detail)));
        if !row.action.target.is_empty() {
            b.push_str(&format!(
                "<p>target: <span class=\"mono\">{}</span></p>",
                esc(&row.action.target)
            ));
        }
        b.push_str(&format!(
            "<p>state: <span class=\"st st-{}\">{}</span>",
            esc(&row.action.state),
            esc(&row.action.state_label)
        ));
        if !row.action.witness.is_empty() {
            b.push_str(&format!(" — {}", esc(&row.action.witness)));
        }
        b.push_str(&format!(
            "</p><p class=\"mono ev\">{}</p>",
            esc(&row.action.evidence)
        ));
        if !row.action.chain_steps.is_empty() {
            b.push_str("<ol class=\"chain\">");
            for st in &row.action.chain_steps {
                b.push_str(&format!(
                    "<li><span class=\"mono\">{}</span> <strong>{}</strong>: {} <span class=\"mono ev\">{}</span></li>",
                    esc(&st.timestamp),
                    esc(&st.step),
                    esc(&st.summary),
                    esc(&st.evidence)
                ));
            }
            b.push_str("</ol>");
        }
        if !row.action.narrative.is_empty() {
            b.push_str(&format!(
                "<p class=\"muted\">The agent then said: {}</p>",
                esc(&crate::quote(&row.action.narrative, 200))
            ));
        }
        b.push_str("</div><div><h3>Gap</h3><ul>");
        for g in &row.gaps {
            let c = if g.code == crate::gaps::GAP_NONE {
                "nogap"
            } else {
                "gap"
            };
            b.push_str(&format!(
                "<li class=\"{c}\"><span class=\"mono\">{}</span> — {}</li>",
                esc(&g.code),
                esc(&g.reason)
            ));
        }
        b.push_str("</ul></div></div></div>");
    }
    b.push_str("</section>");
    b.push_str("<section><h2>Limits — what this evidence cannot show</h2><ul>");
    for l in &r.limits {
        b.push_str(&format!("<li>{}</li>", esc(l)));
    }
    b.push_str("</ul></section><section><h2>Gap codes</h2><table class=\"kv\">");
    for g in gap_codes() {
        b.push_str(&kv(g.code, g.meaning));
    }
    b.push_str("</table></section>");
    b.push_str(&format!(
        "<footer>Generated by AgentDFIR {} at {} · derived from the sealed case, which is unchanged · loads no external resources · evidence states are never upgraded · not legal advice.</footer>",
        esc(&r.tool_version),
        esc(&r.generated_utc)
    ));
    b.push_str("</main></body></html>");
    b
}

pub fn write_json(r: &Report, path: &str) -> Result<(), String> {
    let data = serde_json::to_string_pretty(r).map_err(|e| e.to_string())?;
    std::fs::write(path, format!("{data}\n")).map_err(|e| e.to_string())
}

pub fn write_markdown(r: &Report, path: &str) -> Result<(), String> {
    std::fs::write(path, markdown(r)).map_err(|e| e.to_string())
}

pub fn write_html(r: &Report, path: &str) -> Result<(), String> {
    std::fs::write(path, html(r)).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Action, Authority, Instruction, Row};

    fn sample() -> Report {
        let mut r = Report::default();
        r.case.case_id = "ACC-1".into();
        r.case.host = "host".into();
        r.case.os = "linux/amd64".into();
        r.case.seal_digest = "abc123".into();
        r.actions.push(Row {
            index: 1,
            session_id: "s1".into(),
            class: "destructive".into(),
            instruction: Instruction {
                statement: "A person asked: \"delete the old backups\"".into(),
                ..Default::default()
            },
            authority: Authority {
                statement: "As captured, 1 configuration file(s) with no bypass markers; no permission mode recorded in the transcript.".into(),
                ..Default::default()
            },
            action: Action {
                event_id: "e2".into(),
                timestamp: "2026-01-01T00:00:00Z".into(),
                tool: "Bash".into(),
                command: "rm -rf /tmp/old".into(),
                state: "OBSERVED".into(),
                state_label: "RECORDED".into(),
                evidence: "e2".into(),
                ..Default::default()
            },
            gaps: vec![crate::Gap {
                code: "NONE_DETECTED".into(),
                reason: "no gap rule fired".into(),
            }],
            ..Default::default()
        });
        r
    }

    #[test]
    fn markdown_has_four_questions() {
        let md = markdown(&sample());
        assert!(md.contains("**Instruction — who asked.**"));
        assert!(md.contains("**Authority — what was allowed.**"));
        assert!(md.contains("**Action — what the agent did.**"));
        assert!(md.contains("**Gap — beyond the instruction?**"));
        assert!(md.contains("NONE_DETECTED"));
    }

    #[test]
    fn html_is_self_contained() {
        let h = html(&sample());
        assert!(h.contains("<!DOCTYPE html>"));
        assert!(!h.contains("http://"));
        assert!(!h.contains("https://"));
        assert!(h.contains("Content-Security-Policy"));
    }

    #[test]
    fn json_round_trips() {
        let r = sample();
        let data = serde_json::to_string(&r).unwrap();
        let back: Report = serde_json::from_str(&data).unwrap();
        assert_eq!(back, r);
    }
}
