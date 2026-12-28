//! Resolve which AI login a piece of evidence ran under.
//!
//! One person often has more than one — a work Claude seat and a personal
//! ChatGPT plan, or two Claude config directories — and an analyst has
//! to know which one a finding belongs to before they can act on it.
//! The login lives in the product's own settings in each profile
//! directory (`~/.claude.json`, `<CODEX_HOME>/auth.json`), and every
//! event names the file it came from, so an event's account is the
//! account of the profile directory its transcript sits in. Only the
//! identity is read out of those files — email, organisation, plan.
//! Tokens and keys never leave this package.
//!
//! Port of `.upstream/internal/accounts`.

use std::collections::HashMap;
use std::path::Path;

use base64::Engine;
use serde::{Deserialize, Serialize};

use agentdfir_casepkg::{ArtifactRecord, Store};
use agentdfir_sanitize::terminal;

/// One AI login found in the case.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Account {
    /// Profile root, e.g. `.claude`, `.codex`, `cowork:<uuid>`.
    pub key: String,
    /// What the UI prints.
    pub label: String,
    pub product: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub email: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub org: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plan: String,
    /// The collected file the identity was read from.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// False: activity found, login file not collected.
    pub known: bool,
    pub events: usize,
}

/// Map a logical evidence path to the profile it belongs to.
pub fn key(logical: &str, product: &str) -> String {
    let p = logical.strip_prefix('/').unwrap_or(logical);
    if let Some(i) = p.find("local-agent-mode-sessions/") {
        let rest = &p[i + "local-agent-mode-sessions/".len()..];
        if let Some(j) = rest.find('/') {
            if j > 0 {
                return format!("cowork:{}", &rest[..j]);
            }
        }
    }
    let seg = match p.find('/') {
        Some(i) => &p[..i],
        None => p,
    };
    if seg.starts_with('.') && seg != "." && seg != ".." {
        // `~/.claude.json` belongs to `~/.claude`, the default profile.
        if seg == ".claude.json" {
            return ".claude".into();
        }
        return seg.to_string();
    }
    if !product.is_empty() {
        return product.to_string();
    }
    "unknown".into()
}

/// Resolve an evidence reference (`path:line (artifact …)`) or a logical
/// path to a profile key.
pub fn key_for_ref(ref_: &str, product: &str) -> String {
    let mut p = ref_;
    if let Some(i) = p.find(" (") {
        p = &p[..i];
    }
    if let Some(i) = p.rfind(':') {
        if i > 0 {
            p = &p[..i];
        }
    }
    key(p, product)
}

fn product_name_map() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        ("claude-code", "Claude Code"),
        ("claude-cowork", "Claude desktop"),
        ("codex-cli", "Codex"),
        ("codex-app", "Codex app"),
        ("gemini-cli", "Gemini CLI"),
        ("cursor", "Cursor"),
        ("copilot-cli", "Copilot CLI"),
        ("copilot-chat", "Copilot Chat"),
        ("cline", "Cline"),
        ("roo", "Roo"),
        ("openclaw", "OpenClaw"),
        ("opencode", "OpenCode"),
        ("aider", "Aider"),
        ("warp", "Warp"),
    ])
}

/// Display name of a product id.
pub fn product_name(p: &str) -> String {
    product_name_map()
        .get(p)
        .map(|s| (*s).to_string())
        .unwrap_or_else(|| p.to_string())
}

/// The one line a report prints for an account.
pub fn label(a: &Account) -> String {
    let name = product_name(&a.product);
    if !a.email.is_empty() {
        let mut l = format!("{name} · {}", a.email);
        if !a.org.is_empty() {
            l += &format!(" ({})", a.org);
        } else if !a.plan.is_empty() {
            l += &format!(" ({})", a.plan);
        }
        return l;
    }
    if !a.plan.is_empty() {
        return format!("{name} · {}", a.plan);
    }
    if a.key.starts_with('.') {
        return format!("{name} · profile ~{} (login not recorded)", a.key);
    }
    format!("{name} (login not recorded)")
}

/// Read the identity out of a collected `~/.claude.json`. The second
/// value is the account uuid, which Cowork keys its sessions by.
pub fn claude(b: &[u8], logical: &str, product: &str) -> (Option<Account>, String) {
    let cfg: serde_json::Value = match serde_json::from_slice(b) {
        Ok(v) => v,
        Err(_) => return (None, String::new()),
    };
    let oauth = cfg.get("oauthAccount");
    let get = |k: &str| {
        oauth
            .and_then(|o| o.get(k))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    };
    let uuid = get("accountUuid");
    let email = get("emailAddress");
    let org = get("organizationName");
    let seat = get("seatTier");
    let mut k = ".claude".to_string();
    let dir = Path::new(logical.strip_prefix('/').unwrap_or(logical))
        .parent()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    if dir != "." && !dir.is_empty() {
        k = key(&format!("{dir}/x"), product);
    }
    let mut acc = Account {
        key: k,
        product: "claude-code".into(),
        source: logical.to_string(),
        known: !email.is_empty(),
        email: terminal(&email),
        org: terminal(&org),
        plan: terminal(&seat),
        ..Default::default()
    };
    acc.label = label(&acc);
    (Some(acc), uuid)
}

/// Read the email and plan out of `auth.json`'s `id_token` claims. The
/// token is not verified — this is attribution, not authentication —
/// and no token or key is kept.
pub fn codex(b: &[u8], logical: &str) -> Option<Account> {
    let auth: serde_json::Value = serde_json::from_slice(b).ok()?;
    let mut acc = Account {
        key: key(logical, "codex-cli"),
        product: "codex-cli".into(),
        source: logical.to_string(),
        ..Default::default()
    };
    if let Some(id_token) = auth
        .get("tokens")
        .and_then(|t| t.get("id_token"))
        .and_then(|v| v.as_str())
    {
        let parts: Vec<&str> = id_token.split('.').collect();
        if parts.len() == 3 {
            if let Ok(raw) = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(parts[1].trim_end_matches('='))
            {
                if let Ok(claims) = serde_json::from_slice::<serde_json::Value>(&raw) {
                    if let Some(email) = claims.get("email").and_then(|v| v.as_str()) {
                        acc.email = terminal(email);
                    }
                    if let Some(plan) = claims
                        .get("https://api.openai.com/auth")
                        .and_then(|a| a.get("chatgpt_plan_type"))
                        .and_then(|v| v.as_str())
                    {
                        if !plan.is_empty() {
                            acc.plan = format!("ChatGPT {}", terminal(plan));
                        }
                    }
                }
            }
        }
    }
    if acc.email.is_empty() {
        if let Some(api_key) = auth.get("OPENAI_API_KEY").and_then(|v| v.as_str()) {
            if !api_key.is_empty() {
                acc.plan = "API key".into();
            }
        }
    }
    acc.known = !acc.email.is_empty() || !acc.plan.is_empty();
    acc.label = label(&acc);
    Some(acc)
}

/// Read every collected login file and return the accounts by profile
/// key, plus the Claude account uuid per key (for the Cowork match).
pub fn identities(
    store: &Store,
    arts: &[ArtifactRecord],
) -> (HashMap<String, Account>, HashMap<String, String>) {
    let mut accts: HashMap<String, Account> = HashMap::new();
    let mut uuids: HashMap<String, String> = HashMap::new();
    for a in arts {
        if a.status != agentdfir_casepkg::STATUS_OK {
            continue;
        }
        let base = Path::new(&a.logical_path)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        if base == ".claude.json" && a.product != "claude-cowork" {
            if let Ok(b) = store.read_all(&a.artifact_id, 8 << 20) {
                if let (Some(acc), u) = claude(&b, &a.logical_path, &a.product) {
                    uuids.insert(acc.key.clone(), u);
                    accts.insert(acc.key.clone(), acc);
                }
            }
        } else if base == "auth.json" && a.product.starts_with("codex") {
            if let Ok(b) = store.read_all(&a.artifact_id, 1 << 20) {
                if let Some(acc) = codex(&b, &a.logical_path) {
                    accts.insert(acc.key.clone(), acc);
                }
            }
        }
    }
    (accts, uuids)
}

/// Return the account an evidence path belongs to, creating an
/// unknown-login placeholder (and, for Cowork, borrowing the Claude CLI
/// identity of the same account uuid) when no login file names it.
pub fn resolve(
    accts: &mut HashMap<String, Account>,
    uuids: &HashMap<String, String>,
    logical: &str,
    product: &str,
) -> Account {
    let k = key(logical, product);
    if let Some(acc) = accts.get_mut(&k) {
        if acc.product.is_empty() {
            acc.product = product.to_string();
            acc.label = label(acc);
        }
        return acc.clone();
    }
    let mut acc = Account {
        key: k.clone(),
        product: product.to_string(),
        ..Default::default()
    };
    if let Some(want) = k.strip_prefix("cowork:") {
        for (key, u) in uuids {
            if u == want && !u.is_empty() {
                if let Some(c) = accts.get(key) {
                    acc.email = c.email.clone();
                    acc.org = c.org.clone();
                    acc.plan = c.plan.clone();
                    acc.source = c.source.clone();
                    acc.known = true;
                }
                break;
            }
        }
    }
    acc.label = label(&acc);
    accts.insert(k, acc.clone());
    acc
}

/// Resolve an evidence path to an account key.
pub fn key_for_path(path: &str, product: &str) -> String {
    key(path, product)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keys_by_product() {
        assert!(
            key_for_path(".claude/projects/x.jsonl", "claude-code").starts_with("claude-code:")
                || key_for_path(".claude/projects/x.jsonl", "claude-code") == ".claude"
        );
        assert_eq!(key(".claude/projects/p/s1.jsonl", "cursor"), ".claude");
        assert_eq!(key(".claude.json", "cursor"), ".claude");
        assert_eq!(
            key(".claude-work/projects/p/s.jsonl", "cursor"),
            ".claude-work"
        );
        assert_eq!(key(".codex/sessions/r.jsonl", "cursor"), ".codex");
        assert_eq!(
            key(
                "Library/Application Support/Claude/local-agent-mode-sessions/acct-1/o/s/a.jsonl",
                "cursor"
            ),
            "cowork:acct-1"
        );
        assert_eq!(
            key_for_ref(".codex/x.jsonl:4 (artifact ab)", "codex-cli"),
            ".codex"
        );
    }
    #[test]
    fn codex_claims_no_token_leak() {
        let claims = serde_json::json!({"email": "bo@example.org", "https://api.openai.com/auth": {"chatgpt_plan_type": "plus"}});
        let tok = format!(
            "h.{}.sig",
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(&claims).unwrap())
        );
        let raw = serde_json::json!({"tokens": {"id_token": tok}});
        let acc = codex(&serde_json::to_vec(&raw).unwrap(), ".codex/auth.json").unwrap();
        assert_eq!(acc.email, "bo@example.org");
        assert_eq!(acc.plan, "ChatGPT plus");
        assert!(!acc.label.contains("sig"));
        assert!(!acc.label.contains(&tok));
    }
    #[test]
    fn claude_identity() {
        let raw = serde_json::json!({"oauthAccount": {"accountUuid": "u1", "emailAddress": "a@x.io", "organizationName": "Org", "seatTier": "pro"}});
        let (acc, uuid) = claude(
            &serde_json::to_vec(&raw).unwrap(),
            ".claude.json",
            "claude-code",
        );
        assert_eq!(uuid, "u1");
        let acc = acc.unwrap();
        assert_eq!(acc.key, ".claude");
        assert_eq!(acc.email, "a@x.io");
        assert!(acc.known);
    }
    #[test]
    fn product_names_and_labels() {
        assert_eq!(product_name("claude-code"), "Claude Code");
        assert_eq!(product_name("nope"), "nope");
        let a = Account {
            product: "claude-code".into(),
            email: "a@x.io".into(),
            plan: "pro".into(),
            ..Default::default()
        };
        assert_eq!(label(&a), "Claude Code · a@x.io (pro)");
    }
}
