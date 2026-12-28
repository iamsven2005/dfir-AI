use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServer {
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub pinned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpFinding {
    pub server: String,
    pub issue: String,
    pub severity: String,
}

#[derive(Debug, Error)]
pub enum McpAuditError {
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Parse an `.mcp.json` / settings file into servers.
pub fn parse_mcp_config(text: &str) -> Result<Vec<McpServer>, McpAuditError> {
    let value: serde_json::Value = serde_json::from_str(text)?;
    let servers = value
        .get("mcpServers")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::new();
    for (name, config) in servers {
        let command = config
            .get("command")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let args = config
            .get("args")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let url = config
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::to_string);
        out.push(McpServer {
            name,
            command,
            args,
            url,
            pinned: config
                .get("pinned")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
        });
    }
    Ok(out)
}

pub fn audit_servers(servers: &[McpServer]) -> Vec<McpFinding> {
    let mut findings = Vec::new();
    for server in servers {
        if server
            .url
            .as_deref()
            .map(|u| u.starts_with("http://"))
            .unwrap_or(false)
        {
            findings.push(McpFinding {
                server: server.name.clone(),
                issue: "plaintext http url".into(),
                severity: "HIGH".into(),
            });
        }
        if !server.pinned && !server.command.is_empty() {
            findings.push(McpFinding {
                server: server.name.clone(),
                issue: "unpinned server".into(),
                severity: "MEDIUM".into(),
            });
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_and_audits() {
        let servers = parse_mcp_config(r#"{"mcpServers":{"fs":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem"]}}}"#).unwrap();
        assert_eq!(servers.len(), 1);
        assert!(!audit_servers(&servers).is_empty());
    }
}
