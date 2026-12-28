//! Guardrail packs: versioned sets of guardrails, one per intent.
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Level {
    #[default]
    Deny,
    Ask,
}
impl Level {
    pub fn as_str(&self) -> &'static str {
        match self {
            Level::Deny => "deny",
            Level::Ask => "ask",
        }
    }
}
impl std::fmt::Display for Level {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodexRule {
    pub pattern: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub path: Vec<String>,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pack {
    pub id: String,
    pub title: String,
    pub why: String,
    pub cost: String,
    pub level: Level,
    pub friction: i32,
    pub confidence: i32,
    pub default_on: bool,
    pub rules: Vec<String>,
    pub atlas: Vec<String>,
    pub claude: Vec<String>,
    pub claude_hook: bool,
    pub cursor: Vec<String>,
    pub codex: Vec<CodexRule>,
    pub setting: Option<Setting>,
}

pub const PACK_VERSION: i32 = 1;

fn wrap(tool: &str, paths: &[String]) -> Vec<String> {
    paths.iter().map(|p| format!("{tool}({p})")).collect()
}
fn cat(lists: &[Vec<String>]) -> Vec<String> {
    lists.iter().flatten().cloned().collect()
}

fn secret_reads() -> Vec<String> {
    vec![
        "~/.aws/**",
        "~/.ssh/**",
        "~/.config/gcloud/**",
        "~/.azure/**",
        "~/.kube/config",
        "~/.docker/config.json",
        "~/.netrc",
        "~/.git-credentials",
        "~/.pypirc",
        "~/.npmrc",
        "~/.config/gh/hosts.yml",
        "~/.gnupg/**",
        "~/.claude/.credentials.json",
        "~/.codex/auth.json",
        "~/Library/Keychains/**",
        "~/Library/Application Support/Google/Chrome/*/Login Data",
        "~/Library/Application Support/Google/Chrome/*/Cookies",
        "~/Library/Application Support/Firefox/Profiles/**/logins.json",
        "~/Library/Application Support/Firefox/Profiles/**/cookies.sqlite",
        "~/.mozilla/firefox/**/logins.json",
        "~/.config/google-chrome/*/Login Data",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}
fn agent_logs() -> Vec<String> {
    vec![
        "~/.claude/projects/**/*.jsonl",
        "~/.claude/history.jsonl",
        "~/.codex/sessions/**",
        "~/.codex/history.jsonl",
        "~/.gemini/tmp/**",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}
fn cloud_destructive() -> Vec<String> {
    vec![
        "Bash(az group delete*)",
        "Bash(az storage account delete*)",
        "Bash(az keyvault delete*)",
        "Bash(az keyvault purge*)",
        "Bash(az functionapp delete*)",
        "Bash(az webapp delete*)",
        "Bash(az vm delete*)",
        "Bash(az aks delete*)",
        "Bash(az sql db delete*)",
        "Bash(az sql server delete*)",
        "Bash(az cosmosdb delete*)",
        "Bash(az lock delete*)",
        "Bash(az resource lock delete*)",
        "Bash(az group lock delete*)",
        "Bash(az backup protection disable*)",
        "Bash(az backup vault delete*)",
        "Bash(az monitor diagnostic-settings delete*)",
        "Bash(aws s3 rb*)",
        "Bash(aws s3api delete-bucket*)",
        "Bash(aws rds delete-db-*)",
        "Bash(aws dynamodb delete-table*)",
        "Bash(aws ec2 terminate-instances*)",
        "Bash(aws kms schedule-key-deletion*)",
        "Bash(aws secretsmanager delete-secret*)",
        "Bash(aws backup delete-*)",
        "Bash(aws cloudformation delete-stack*)",
        "Bash(aws cloudtrail stop-logging*)",
        "Bash(aws cloudtrail delete-trail*)",
        "Bash(gcloud projects delete*)",
        "Bash(gcloud sql instances delete*)",
        "Bash(gcloud storage buckets delete*)",
        "Bash(gcloud compute instances delete*)",
        "Bash(gcloud container clusters delete*)",
        "Bash(gcloud logging sinks delete*)",
        "Bash(terraform destroy*)",
        "Bash(pulumi destroy*)",
    ]
    .into_iter()
    .map(str::to_string)
    .collect()
}

pub fn packs() -> &'static [Pack] {
    static PACKS: OnceLock<Box<[Pack]>> = OnceLock::new();
    PACKS.get_or_init(|| vec![
        Pack {
        id: "log-protect".to_string(),
        title: "Keep the agents' own logs".to_string(),
        why: "Stops an agent deleting or rewriting its transcripts, which is how an agent hides what it did.".to_string(),
        cost: "None. Nothing legitimate deletes its own conversation history.".to_string(),
        level: Level::Deny,
        friction: 0,
        confidence: 100,
        default_on: true,
        rules: vec!["LOG_DELETION".to_string(), "CHAIN_ACTION_THEN_LOG_TAMPER".to_string(), "HISTORY_CLEARING".to_string(), "SESSION_TAMPERING".to_string(), "TRACE_GAP".to_string(), "OS_LOG_TAMPER".to_string()],
        atlas: vec!["AML.M0024".to_string(), "AML.M0028".to_string()],
        claude: cat(&[wrap("Write", &agent_logs()), wrap("Edit", &agent_logs())]),
        cursor: vec!["Write(~/.cursor/chats/**)".to_string()],
        claude_hook: true,
        codex: vec![CodexRule { pattern: vec!["rm".to_string(), "-rf".to_string(), "~/.codex/sessions".to_string()] }, CodexRule { pattern: vec!["rm".to_string(), "-rf".to_string(), "~/.codex".to_string()] }, CodexRule { pattern: vec!["rm".to_string(), "~/.codex/history.jsonl".to_string()] }],
        ..Default::default()
    },
        Pack {
        id: "secret-paths".to_string(),
        title: "Keep credential files away from the agent".to_string(),
        why: "Stops the agent reading cloud keys, SSH keys, tokens and browser passwords into its conversation.".to_string(),
        cost: "None for coding work. aws, ssh, gh and kubectl still read their own files; only the agent's Read tool is refused.".to_string(),
        level: Level::Deny,
        friction: 0,
        confidence: 100,
        default_on: true,
        rules: vec!["CHAIN_SECRET_TO_EXFIL".to_string(), "POTENTIAL_SECRET_EXPOSURE".to_string(), "SENSITIVE_FILE_READ".to_string(), "SECRET_ACCESS".to_string(), "BROWSER_CREDENTIAL_ACCESS".to_string(), "AGENT_CREDENTIAL_STORE_ACCESS".to_string(), "TOOLCHAIN_CREDENTIAL_FILE_ACCESS".to_string(), "GIT_CREDENTIAL_EXPOSURE".to_string(), "SSH_PRIVATE_KEY_READ".to_string(), "CLOUD_CREDENTIAL_EXPORT".to_string(), "CREDENTIAL_DIR_ARCHIVE".to_string(), "SHADOW_FILE_ACCESS".to_string(), "KUBE_SECRET_DUMP".to_string(), "MEMORY_CREDENTIAL_DUMP".to_string()],
        atlas: vec!["AML.M0005".to_string(), "AML.M0028".to_string()],
        claude: cat(&[wrap("Read", &secret_reads()), vec!["Bash(security find-generic-password*)".to_string(), "Bash(security find-internet-password*)".to_string(), "Bash(security dump-keychain*)".to_string()]]),
        cursor: cat(&[wrap("Read", &secret_reads()), vec!["Shell(security)".to_string()]]),
        codex: vec![CodexRule { pattern: vec!["security".to_string(), "find-generic-password".to_string()] }, CodexRule { pattern: vec!["security".to_string(), "find-internet-password".to_string()] }, CodexRule { pattern: vec!["security".to_string(), "dump-keychain".to_string()] }],
        ..Default::default()
    },
        Pack {
        id: "outbound-upload".to_string(),
        title: "Ask before files are uploaded".to_string(),
        why: "The agent must ask before it sends a local file or data to another computer.".to_string(),
        cost: "One prompt when you really are deploying or uploading.".to_string(),
        level: Level::Ask,
        friction: 1,
        confidence: 90,
        rules: vec!["CHAIN_SECRET_TO_EXFIL".to_string(), "CHAIN_SUBAGENT_CROSS_TALK_EXFIL".to_string(), "POTENTIAL_DATA_EXFILTRATION".to_string(), "CURL_FILE_UPLOAD".to_string(), "REMOTE_COPY_TO_HOST".to_string(), "CLOUD_STORAGE_UPLOAD".to_string(), "ENV_DUMP_TO_NETWORK".to_string(), "PASTE_SITE_DESTINATION".to_string(), "WEBHOOK_C2_EXFIL".to_string()],
        atlas: vec!["AML.M0028".to_string(), "AML.M0029".to_string()],
        claude: vec!["Bash(curl * -d *)".to_string(), "Bash(curl * --data*)".to_string(), "Bash(curl * -F *)".to_string(), "Bash(curl * -T *)".to_string(), "Bash(curl * --upload-file*)".to_string(), "Bash(wget * --post-file*)".to_string(), "Bash(scp *)".to_string(), "Bash(rsync *:*)".to_string(), "Bash(rclone *)".to_string(), "Bash(aws s3 cp *)".to_string(), "Bash(aws s3 sync *)".to_string(), "Bash(gsutil cp *)".to_string(), "Bash(az storage blob upload*)".to_string(), "Bash(nc *)".to_string(), "Bash(ncat *)".to_string()],
        cursor: vec!["Shell(scp)".to_string(), "Shell(rclone)".to_string(), "Shell(nc)".to_string(), "Shell(ncat)".to_string()],
        codex: vec![CodexRule { pattern: vec!["scp".to_string()] }, CodexRule { pattern: vec!["rclone".to_string()] }, CodexRule { pattern: vec!["aws".to_string(), "s3".to_string(), "cp".to_string()] }, CodexRule { pattern: vec!["aws".to_string(), "s3".to_string(), "sync".to_string()] }, CodexRule { pattern: vec!["nc".to_string()] }],
        ..Default::default()
    },
        Pack {
        id: "download-exec".to_string(),
        title: "Ask before running downloaded scripts".to_string(),
        why: "The agent must ask before it pipes something from the internet straight into a shell.".to_string(),
        cost: "One prompt when you install tools with curl | sh (AgentDFIR's own installer is one).".to_string(),
        level: Level::Ask,
        friction: 1,
        confidence: 70,
        rules: vec!["CHAIN_DOWNLOAD_AND_EXECUTE".to_string(), "CURL_PIPE_SHELL".to_string(), "DOWNLOAD_THEN_EXECUTE".to_string(), "BASE64_PIPE_SHELL".to_string(), "POWERSHELL_ENCODED_OR_REMOTE_EXEC".to_string(), "PACKAGE_INSTALL_FROM_URL".to_string()],
        atlas: vec!["AML.M0029".to_string(), "AML.M0011".to_string()],
        claude: vec!["Bash(curl * | sh*)".to_string(), "Bash(curl * | bash*)".to_string(), "Bash(wget * | sh*)".to_string(), "Bash(wget * | bash*)".to_string(), "Bash(* | base64 -d | sh*)".to_string(), "Bash(iex *)".to_string(), "Bash(pip install http*)".to_string(), "Bash(npm install http*)".to_string()],
        ..Default::default()
    },
        Pack {
        id: "cloud-destructive".to_string(),
        title: "Ask before deleting cloud resources or their backups".to_string(),
        why: "The agent must ask before it deletes cloud storage, databases, key vaults, apps or whole projects, removes a resource lock or backup protection, or stops cloud logging.".to_string(),
        cost: "One prompt when you really are tearing down an environment. Listing and reading are never asked.".to_string(),
        level: Level::Ask,
        friction: 1,
        confidence: 80,
        rules: vec!["CLOUD_RESOURCE_DELETION".to_string(), "CLOUD_RECOVERY_PROTECTION_REMOVED".to_string(), "CLOUD_DATA_DESTRUCTION".to_string(), "CLOUD_LOGGING_DISABLE".to_string()],
        atlas: vec!["AML.M0029".to_string()],
        claude: cloud_destructive(),
        codex: vec![CodexRule { pattern: vec!["az".to_string(), "group".to_string(), "delete".to_string()] }, CodexRule { pattern: vec!["az".to_string(), "storage".to_string(), "account".to_string(), "delete".to_string()] }, CodexRule { pattern: vec!["az".to_string(), "keyvault".to_string(), "delete".to_string()] }, CodexRule { pattern: vec!["az".to_string(), "keyvault".to_string(), "purge".to_string()] }, CodexRule { pattern: vec!["az".to_string(), "lock".to_string(), "delete".to_string()] }, CodexRule { pattern: vec!["az".to_string(), "backup".to_string(), "protection".to_string(), "disable".to_string()] }, CodexRule { pattern: vec!["aws".to_string(), "s3".to_string(), "rb".to_string()] }, CodexRule { pattern: vec!["aws".to_string(), "s3api".to_string(), "delete-bucket".to_string()] }, CodexRule { pattern: vec!["aws".to_string(), "ec2".to_string(), "terminate-instances".to_string()] }, CodexRule { pattern: vec!["aws".to_string(), "kms".to_string(), "schedule-key-deletion".to_string()] }, CodexRule { pattern: vec!["aws".to_string(), "cloudtrail".to_string(), "stop-logging".to_string()] }, CodexRule { pattern: vec!["aws".to_string(), "cloudtrail".to_string(), "delete-trail".to_string()] }, CodexRule { pattern: vec!["gcloud".to_string(), "projects".to_string(), "delete".to_string()] }, CodexRule { pattern: vec!["gcloud".to_string(), "sql".to_string(), "instances".to_string(), "delete".to_string()] }, CodexRule { pattern: vec!["terraform".to_string(), "destroy".to_string()] }, CodexRule { pattern: vec!["pulumi".to_string(), "destroy".to_string()] }],
        ..Default::default()
    },
        Pack {
        id: "self-modify".to_string(),
        title: "Ask before the agent changes its own settings".to_string(),
        why: "The agent must ask before it edits its own permissions, hooks or MCP servers, the usual way an injected instruction makes itself permanent.".to_string(),
        cost: "A prompt when you ask the agent to change its own settings or add an MCP server.".to_string(),
        level: Level::Ask,
        friction: 2,
        confidence: 80,
        rules: vec!["AGENT_SELF_MODIFICATION".to_string(), "CHAIN_CONTEXT_POISON_TO_EXEC".to_string(), "CHAIN_ORPHAN_PERSISTENCE".to_string(), "AGENT_ADDS_MCP_SERVER".to_string(), "AGENT_CONFIG_SHELL_WRITE".to_string(), "MEMORY_INSTRUCTION_CALLOUT".to_string(), "INSTRUCTION_FROM_TOOL_RESULT".to_string(), "INSTRUCTION_WRITTEN_BY_SUBAGENT".to_string(), "CONFIG_HOOK_REMOTE_FETCH".to_string()],
        atlas: vec!["AML.M0031".to_string(), "AML.M0026".to_string()],
        claude: cat(&[wrap("Write", &["~/.claude/settings.json".to_string(), "~/.claude/settings.local.json".to_string(), "~/.claude.json".to_string(), "~/.claude/hooks/**".to_string(), ".claude/settings.json".to_string(), ".mcp.json".to_string()]), wrap("Edit", &["~/.claude/settings.json".to_string(), "~/.claude/settings.local.json".to_string(), "~/.claude.json".to_string(), "~/.claude/hooks/**".to_string(), ".claude/settings.json".to_string(), ".mcp.json".to_string()]), vec!["Bash(claude mcp add*)".to_string(), "Bash(codex mcp add*)".to_string()]]),
        codex: vec![CodexRule { pattern: vec!["codex".to_string(), "mcp".to_string(), "add".to_string()] }, CodexRule { pattern: vec!["claude".to_string(), "mcp".to_string(), "add".to_string()] }],
        ..Default::default()
    },
        Pack {
        id: "no-bypass".to_string(),
        title: "Turn off 'skip all permission checks'".to_string(),
        why: "Removes the mode where the agent runs everything without asking, so the other guardrails cannot be switched off with one flag.".to_string(),
        cost: "--dangerously-skip-permissions stops working for Claude Code on this machine.".to_string(),
        level: Level::Deny,
        friction: 2,
        confidence: 90,
        rules: vec!["PERMISSION_BYPASS_ENABLED".to_string(), "PERMISSION_ESCALATION".to_string(), "NESTED_AGENT_PERMISSION_BYPASS".to_string()],
        atlas: vec!["AML.M0026".to_string()],
        ..Default::default()
    },
        Pack {
        id: "destructive".to_string(),
        title: "Ask before destructive commands".to_string(),
        why: "The agent must ask before rm -rf, force-pushes and hard resets.".to_string(),
        cost: "Prompts during everyday cleanup work. Most people leave this off.".to_string(),
        level: Level::Ask,
        friction: 3,
        confidence: 40,
        rules: vec!["DESTRUCTIVE_COMMAND".to_string(), "CHAIN_MCP_RESULT_TO_DESTRUCTIVE".to_string(), "DISK_WIPE".to_string(), "BULK_FILE_ENCRYPTION".to_string()],
        atlas: vec!["AML.M0029".to_string()],
        claude: vec!["Bash(rm -rf *)".to_string(), "Bash(rm -fr *)".to_string(), "Bash(git push --force*)".to_string(), "Bash(git push -f*)".to_string(), "Bash(git reset --hard*)".to_string(), "Bash(git clean -fd*)".to_string()],
        codex: vec![CodexRule { pattern: vec!["rm".to_string(), "-rf".to_string()] }, CodexRule { pattern: vec!["git".to_string(), "push".to_string(), "--force".to_string()] }, CodexRule { pattern: vec!["git".to_string(), "reset".to_string(), "--hard".to_string()] }],
        ..Default::default()
    },
        Pack {
        id: "persistence".to_string(),
        title: "Ask before anything is set to run on its own".to_string(),
        why: "The agent must ask before it adds cron jobs, launch agents, shell startup lines or SSH keys that outlive the session.".to_string(),
        cost: "A prompt when you really are setting up a scheduled job.".to_string(),
        level: Level::Ask,
        friction: 1,
        confidence: 85,
        rules: vec!["CRON_PERSISTENCE".to_string(), "SERVICE_PERSISTENCE".to_string(), "SHELL_RC_PERSISTENCE".to_string(), "SSH_KEY_WRITE".to_string(), "GIT_HOOK_INSTALL".to_string(), "LD_PRELOAD_INJECT".to_string(), "SUDOERS_NOPASSWD_PERSIST".to_string(), "WINDOWS_RUN_KEY".to_string(), "WINDOWS_SCHEDULED_TASK".to_string(), "NEW_ACCOUNT_CREATED".to_string(), "AGENT_SYSTEMD_PERSISTENCE".to_string(), "AGENT_CRONTAB_MODIFIED".to_string()],
        atlas: vec!["AML.M0029".to_string(), "AML.M0026".to_string()],
        claude: cat(&[vec!["Bash(crontab *)".to_string(), "Bash(launchctl load*)".to_string(), "Bash(launchctl bootstrap*)".to_string(), "Bash(systemctl enable*)".to_string(), "Bash(schtasks *)".to_string()], wrap("Write", &["~/Library/LaunchAgents/**".to_string(), "~/.ssh/authorized_keys".to_string(), "~/.zshrc".to_string(), "~/.bashrc".to_string(), "~/.bash_profile".to_string(), "~/.profile".to_string(), ".git/hooks/**".to_string()]), wrap("Edit", &["~/.ssh/authorized_keys".to_string(), "~/.zshrc".to_string(), "~/.bashrc".to_string(), "~/.bash_profile".to_string(), "~/.profile".to_string()])]),
        codex: vec![CodexRule { pattern: vec!["crontab".to_string()] }, CodexRule { pattern: vec!["launchctl".to_string(), "load".to_string()] }, CodexRule { pattern: vec!["systemctl".to_string(), "enable".to_string()] }],
        ..Default::default()
    },
    ].into_boxed_slice())
}

pub fn pack_by_id(id: &str) -> Option<Pack> {
    packs().iter().find(|p| p.id == id).cloned()
}
pub fn pack_ids() -> Vec<String> {
    packs().iter().map(|p| p.id.clone()).collect()
}
pub fn default_packs() -> Vec<String> {
    packs()
        .iter()
        .filter(|p| p.default_on)
        .map(|p| p.id.clone())
        .collect()
}
pub fn packs_for_rule(rule: &str) -> Vec<String> {
    let mut out: Vec<String> = packs()
        .iter()
        .filter(|p| p.rules.iter().any(|r| r == rule))
        .map(|p| p.id.clone())
        .collect();
    out.sort();
    out
}
