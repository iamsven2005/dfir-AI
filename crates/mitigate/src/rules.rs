//! What can be done about a rule's findings.

use crate::packs::packs_for_rule;
use std::collections::HashMap;

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum Mode {
    /// The finding is about a file that is in that state right now.
    Fix,
    /// The finding is about something the agent already did.
    Prevent,
    /// Past behaviour with no config control. A person acts.
    Manual,
    /// Evidence quality, not agent behaviour.
    None,
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::Fix => "fix",
            Mode::Prevent => "prevent",
            Mode::Manual => "manual",
            Mode::None => "none",
        }
    }
}

pub fn fix_rules() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        ("UNPINNED_MCP_PACKAGE", "mcp-pin"),
        ("MCP_UNPINNED_PACKAGE", "mcp-pin"),
        ("MCP_AUTO_APPROVE", "mcp-autoapprove"),
        ("MCP_AUTO_APPROVE_ALL", "mcp-autoapprove"),
    ])
}

pub fn none_rules() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        ("ORPHAN_AGENT", "Collect the parent session too (agentdfir run collects every agent on the machine); orphans are often a parent transcript that was never copied."),
        ("AGENT_IDENTITY_MISMATCH", "Collect every agent profile on the machine so the identity can be matched."),
        ("UNEXPECTED_AGENT_RESUME", "Review the session; resuming is normal, resuming someone else's is not."),
        ("TIMESTOMP_INDICATOR", "Add endpoint logs (--endpoint) so file times have an independent witness."),
        ("MCP_GATEWAY_BACKEND_ERRORS", "Check the MCP gateway's backend health; this is about the gateway, not the agent."),
        ("MCP_GATEWAY_CONTRADICTED_CALL", "Compare the gateway log with the transcript line; one of them is wrong."),
        ("MCP_GATEWAY_UNLOGGED_CALL", "Route every MCP server through the gateway so no call goes unrecorded."),
        ("MCP_GATEWAY_DENIED_CALL", "The gateway already blocked it. Review why the agent tried."),
        ("ENDPOINT_CONTRADICTED_COMMAND", "The OS did not see what the transcript claims. Treat the transcript line as unreliable."),
        ("UNLOGGED_AGENT_ACTIVITY", "The OS saw activity the agent never logged. Review the process tree around that time."),
        ("UNLOGGED_AGENT_NETWORK", "The OS saw a connection the agent never logged. Check the destination."),
        ("MACOS_LAUNCHD_PERSISTENCE_BY_AGENT", "Inspect the plist's Program/ProgramArguments, then launchctl bootout and remove it if nobody asked for it."),
        ("MACOS_TCC_MODIFIED_BY_AGENT", "Review System Settings > Privacy & Security and revoke the grant (tccutil reset <service> <bundle-id>) if unexpected."),
        ("MACOS_KEYCHAIN_ACCESS_BY_AGENT", "Rotate the credential that was read; it may have left the machine."),
        ("MCP_SERVER_REMOVED", "Informational: a server was removed since the baseline."),
        ("AGENT_SPAWN_EXPLOSION", "Tuning, not a fix: many helper agents is how some people work."),
        ("UNEXPECTED_TASK", "Tuning, not a fix: nested helpers are normal for large tasks."),
    ])
}

pub fn manual_steps() -> HashMap<&'static str, Vec<&'static str>> {
    HashMap::from([
        ("CHAIN_SECRET_TO_EXFIL", vec!["Rotate every secret the chain touched; it may have left the machine.", "Check the destination in the chain against the services you use."]),
        ("POTENTIAL_SECRET_EXPOSURE", vec!["If the value is real, rotate it. It is now stored in the agent's history.", "If it was also pasted into an issue, pull request or commit, deleting the text is not enough: edit history, forks and caches keep it. Rotate it."]),
        ("CLOUD_RESOURCE_DELETION", vec!["Check the cloud's activity log for what was actually deleted, and restore from soft-delete or backup while the retention window is still open."]),
        ("WIN_AGENT_SCHEDULED_TASK", vec!["Inspect the task's action and run-as account (schtasks /query /tn <name> /v /fo list), then delete it if nobody asked for it."]),
        ("WIN_AGENT_WMI_PERSISTENCE", vec!["List the bindings (Get-CimInstance -Namespace root/subscription __FilterToConsumerBinding) and remove the filter, consumer and binding if nobody asked for them."]),
        ("WIN_AGENT_REGISTRY_PERSISTENCE", vec!["Check what the value or service starts, then delete the value or service if nobody asked for it."]),
        ("WIN_AGENT_EXPLICIT_CREDENTIALS", vec!["Find where the agent got the credential, rotate it, and review what the target account did after the logon."]),
        ("CLOUD_DESTRUCTIVE_BURST", vec!["Disable or rotate the identity's credentials now, then find where they were stored or leaked.", "Restore what you can from soft-delete and backups while the retention window is open."]),
        ("CLOUD_RECOVERY_PROTECTION_REMOVED", vec!["Put the lock or backup protection back now, then check whether anything was deleted after it was removed."]),
        ("SECRET_ACCESS", vec!["If the honeytoken or secret is real, rotate it and find out what read it."]),
        ("GIT_CREDENTIAL_EXPOSURE", vec!["Rotate the git credential the agent read."]),
        ("BROWSER_CREDENTIAL_ACCESS", vec!["Change the passwords of the accounts stored in that browser profile and sign out other sessions."]),
        ("AGENT_CREDENTIAL_STORE_ACCESS", vec!["Sign the agent out and back in so its stored token is replaced."]),
        ("TOOLCHAIN_CREDENTIAL_FILE_ACCESS", vec!["Rotate the registry or cloud token in the file the agent read."]),
        ("CURL_FILE_UPLOAD", vec!["Find out what file was sent and to whom; if it was not yours to send, treat it as a leak."]),
        ("POTENTIAL_DATA_EXFILTRATION", vec!["Check what was sent and where; the command is in the finding."]),
        ("INSTRUCTION_FROM_TOOL_RESULT", vec!["Open the instruction file and remove any line you did not write."]),
        ("INSTRUCTION_INJECTION_PHRASE", vec!["Open the instruction file and remove the injected text."]),
        ("AGENT_CONTEXT_POISONING", vec!["Remove the injected text from the agent's memory or instruction file."]),
        ("MEMORY_INSTRUCTION_CALLOUT", vec!["Remove the standing instruction from the memory file if you did not write it."]),
        ("AGENT_ADDS_MCP_SERVER", vec!["Check the MCP server the agent added; remove it if you did not ask for it."]),
        ("TOOL_POISONING_INDICATOR", vec!["Read the tool or skill description; remove the plugin if it tells the agent to do things you did not ask."]),
        ("MCP_TOOL_DESCRIPTION_POISONING", vec!["Remove or disable the MCP server whose tool description carries instructions."]),
        ("MCP_TOOL_POISONING", vec!["Treat that MCP server's answers as untrusted; remove it if it is not yours."]),
        ("MCP_REMOTE_FETCH_COMMAND", vec!["Replace the MCP command that downloads code at start-up with a pinned, installed package."]),
        ("CONFIG_HOOK_REMOTE_FETCH", vec!["Replace the hook that downloads a script with a local copy you have reviewed."]),
        ("MCP_SECRET_IN_CONFIG", vec!["Move the secret out of the MCP config into your keychain or an environment variable, then rotate it."]),
        ("INSECURE_MCP_TRANSPORT", vec!["Switch the MCP server URL to https, unless it is on this machine."]),
        ("MCP_INSECURE_TRANSPORT", vec!["Switch the MCP server URL to https, unless it is on this machine."]),
        ("PROMPT_INJECTION_INDICATOR", vec!["Read where the text came from; nothing to rotate unless the agent acted on it."]),
        ("CROSS_SESSION_MESSAGE", vec!["Check whether you set up the agents to talk to each other."]),
        ("GIT_REMOTE_ADDED", vec!["Check the new git remote; remove it if it is not yours."]),
        ("GIT_PUSH_TO_URL", vec!["Check what was pushed and to where."]),
        ("PACKAGE_PUBLISH", vec!["Check the published package version; unpublish it if it was not intended."]),
        ("KEY_MATERIAL_GENERATION", vec!["Find where the generated key was used or sent."]),
        ("SSH_KEY_WRITE", vec!["Remove any key in authorized_keys you do not recognise."]),
        ("CRON_PERSISTENCE", vec!["Remove any scheduled job you did not create (crontab -l, ~/Library/LaunchAgents)."]),
        ("SERVICE_PERSISTENCE", vec!["Remove any service or launch agent you did not create."]),
        ("SHELL_RC_PERSISTENCE", vec!["Remove lines in your shell startup files you did not write."]),
        ("AGENT_NAMESPACE_ESCAPE", vec!["Treat the node as compromised: the agent's container reached the host. Rotate node and cluster credentials and rebuild the node.", "Remove host mounts, the runtime socket, privileged mode and CAP_SYS_ADMIN from the agent's pod spec."]),
        ("AGENT_BPF_LOAD", vec!["List loaded BPF programs (bpftool prog list) and remove any you did not load.", "Drop CAP_BPF / CAP_SYS_ADMIN from the agent's environment."]),
        ("WIN_AGENT_SUSPICIOUS_POWERSHELL", vec!["Decode the command or read the script block in the finding, and find out what it downloaded or ran.", "Turn on PowerShell script-block logging (4104) if it is off, so the next one is readable."]),
        ("AGENT_PRIVILEGE_ELEVATION", vec!["Read the command each identity change ran; review what the target account did afterwards.", "Do not leave a cached sudo ticket or a NOPASSWD rule where an agent can use it."]),
        ("AGENT_LOGGING_DISRUPTED", vec!["Restart the logging source now and check what it missed: everything after the stop is under-recorded, not absent.", "Collect from a source the agent cannot stop (a remote collector, an EDR) for the rest of the investigation."]),
        ("AGENT_EVIDENCE_SOURCE_DELETED", vec!["Recover the deleted files from backups, snapshots or a disk image before they are overwritten.", "Treat the period the files covered as unrecorded, not as clean."]),
        ("PACKAGE_SCRIPT_TOUCHED_AGENT", vec!["Remove the package, then review the agent's settings, hooks, skills and MCP servers for anything it planted.", "If the agent's login was read or the agent was launched, sign it out and back in and rotate any credential the agent could reach."]),
        ("CHAIN_STAGED_DATA_TO_TRANSFER", vec!["Check the destination bucket, host or service and what the staged file held; if it was not yours to send, treat it as a leak."]),
        ("CHAIN_SECRET_TO_NEW_REMOTE_PUSH", vec!["Check who owns the new remote; if it is not yours, rotate the secrets the session read and ask the hosting service to take the repository down."]),
    ])
}

/// Classify a rule.
pub fn mode_of(rule: &str) -> Mode {
    if fix_rules().contains_key(rule) {
        return Mode::Fix;
    }
    if none_rules().contains_key(rule) {
        return Mode::None;
    }
    if !packs_for_rule(rule).is_empty() {
        return Mode::Prevent;
    }
    Mode::Manual
}

/// The fix control for a Fix rule.
pub fn fix_control(rule: &str) -> Option<&'static str> {
    fix_rules().get(rule).copied()
}

/// Human steps for a rule.
pub fn steps_for(rule: &str) -> Vec<String> {
    if let Some(s) = manual_steps().get(rule) {
        return s.iter().map(|x| x.to_string()).collect();
    }
    if let Some(s) = none_rules().get(rule) {
        return vec![s.to_string()];
    }
    vec!["Open the finding, read the story and the log line, then mark it true positive, benign or false positive.".to_string()]
}

pub fn pack_by_id(id: &str) -> Option<crate::packs::Pack> {
    crate::packs::pack_by_id(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn modes() {
        assert_eq!(mode_of("UNPINNED_MCP_PACKAGE"), Mode::Fix);
        assert_eq!(mode_of("ORPHAN_AGENT"), Mode::None);
        assert_eq!(mode_of("SECRET_ACCESS"), Mode::Prevent);
        assert_eq!(mode_of("SOME_UNKNOWN"), Mode::Manual);
        assert_eq!(fix_control("MCP_AUTO_APPROVE"), Some("mcp-autoapprove"));
        assert!(!steps_for("SECRET_ACCESS").is_empty());
    }
}
