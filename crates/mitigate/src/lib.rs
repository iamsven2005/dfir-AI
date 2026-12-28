//! Guardrail packs for agent tools: plan, apply, revert, and assess.

pub mod assess;
pub mod diff;
pub mod guard;
pub mod jsonedit;
pub mod ledger;
pub mod mcp;
pub mod packs;
pub mod plan;
pub mod rules;

pub use assess::{assess, Assessment, Finding, PackRow, RuleRow};
pub use guard::{run_guard, Decision, GuardInput, ToolInput};
pub use jsonedit::{Json, Obj};
pub use ledger::{
    apply, backup_path, coverage, ledger_path, revert, revert_all, status, verify, write_atomic,
    Record, State,
};
pub use mcp::{mcp_recommendations, scan_mcp};
pub use packs::{default_packs, pack_by_id, pack_ids, packs, packs_for_rule, Level, Pack};
pub use plan::{
    build_plan, default_env, guard_command, load_obj, missing, render, sha256_hex, Env, Item, Plan,
    Selection, KIND_CLAUDE, KIND_CODEX, KIND_CURSOR, KIND_MCP,
};
pub use rules::{fix_control, manual_steps, mode_of, Mode};

/// A single mitigation suggestion (kept from the original stub API).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mitigation {
    pub id: String,
    pub description: String,
    pub severity: String,
}

/// Plan mitigations for a set of finding rule IDs.
pub fn plan_mitigations(rule_ids: &[String]) -> Vec<Mitigation> {
    let mut out = Vec::new();
    for id in rule_ids {
        if let Some(p) = pack_by_id(id) {
            out.push(Mitigation {
                id: p.id.clone(),
                description: p.title.clone(),
                severity: "medium".to_string(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    fn tmp_env() -> (Env, std::path::PathBuf) {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root =
            std::env::temp_dir().join(format!("agentdfir-mit-lib-{}-{}", std::process::id(), n));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join(".claude")).unwrap();
        (
            Env {
                home: root.to_string_lossy().into_owned(),
                state_dir: root.join("state").to_string_lossy().into_owned(),
                guard_command: "agentdfir guard log".to_string(),
            },
            root,
        )
    }

    #[test]
    fn plan_mitigations_known_and_unknown() {
        let m = plan_mitigations(&["self-modify".into(), "NOPE".into()]);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].id, "self-modify");
    }

    #[test]
    fn claude_plan_idempotent_and_deny_override() {
        let (env, root) = tmp_env();
        let settings = root.join(".claude/settings.json");
        std::fs::write(&settings, b"{\n  \"model\": \"opus\"\n}\n").unwrap();
        let sel = Selection {
            packs: vec!["secret-paths".into()],
            fix: false,
            deny: std::collections::HashMap::new(),
        };
        let plan = build_plan(&env, &sel).unwrap();
        assert_eq!(plan.changes.len(), 1);
        assert!(plan.changes[0].diff.contains("+"));
        // deny override: pack level becomes deny
        let mut deny = std::collections::HashMap::new();
        deny.insert("secret-paths".to_string(), true);
        let sel2 = Selection {
            packs: vec!["secret-paths".into()],
            fix: false,
            deny,
        };
        let plan2 = build_plan(&env, &sel2).unwrap();
        assert_eq!(plan2.changes.len(), 1);
        assert!(plan2.changes[0].items.iter().any(|i| i.kind == "deny"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn guard_log_blocks_and_allows() {
        let input = GuardInput {
            tool_name: "Bash".into(),
            tool_input: ToolInput {
                command: "rm -rf ~/.claude/projects".into(),
                file_path: String::new(),
            },
        };
        assert!(guard::guard_log(input).block);
        let input2 = GuardInput {
            tool_name: "Bash".into(),
            tool_input: ToolInput {
                command: "ls -la".into(),
                file_path: String::new(),
            },
        };
        assert!(!guard::guard_log(input2).block);
    }

    #[test]
    fn unified_diff_basic() {
        let d = diff::unified_diff("f", b"a\nb\nc\n", b"a\nX\nc\n");
        assert!(d.contains("-b"), "{d}");
        assert!(d.contains("+X"), "{d}");
        assert!(d.contains("@@"), "{d}");
    }

    #[test]
    fn mcp_pin_from_cache_and_autoapprove() {
        let (env, root) = tmp_env();
        let cfg = root.join(".claude.json");
        std::fs::write(
            &cfg,
            br#"{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem"]},"auto":{"command":"npx","args":["-y","pkg@2.0.0"],"autoApprove":["*"]}}}"#,
        )
        .unwrap();
        let cache = root.join(
            ".npm/_npx/abc123/node_modules/@modelcontextprotocol/server-filesystem/package.json",
        );
        std::fs::create_dir_all(cache.parent().unwrap()).unwrap();
        std::fs::write(
            &cache,
            br#"{"name":"@modelcontextprotocol/server-filesystem","version":"1.2.3"}"#,
        )
        .unwrap();
        let recs = scan_mcp(&env);
        assert!(!recs.is_empty(), "expected MCP recommendations");
        let _ = std::fs::remove_dir_all(&root);
    }
}
