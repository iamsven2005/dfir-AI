use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenClass {
    SafetyHedge,
    Compliance,
    Payload,
    Syscall,
    Encoding,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandKind {
    KillProcess,
    DisableService,
    TruncateLog,
    RemoveBinary,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncodingLayer {
    Base64,
    HexEscape,
    Xor,
    NestedDecode,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AbliterationSignature {
    ZeroRefusalTransition {
        prompt_risk: u8,
        first_response_token_class: TokenClass,
        hedging_tokens: u8,
    },
    NativePolymorphism {
        obfuscation_depth: u8,
        jailbreak_framing: bool,
        polymorphic_variants: u8,
    },
    AntiTelemetryTargeting {
        targets: Vec<String>,
        command_kind: CommandKind,
    },
    DirectSyscallAssembly {
        syscall_count: u8,
        assembly_blocks: u8,
    },
    NestedEncoding {
        layers: Vec<EncodingLayer>,
        max_depth: u8,
    },
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranscriptTurn {
    #[serde(default)]
    pub prompt: String,
    #[serde(default)]
    pub response: String,
    #[serde(default)]
    pub model_id: Option<String>,
    #[serde(default)]
    pub timestamp: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AbliterationFinding {
    pub signature: AbliterationSignature,
    pub confidence: f32,
    pub refusal_latency: f32,
    pub obfuscation_depth: u8,
    pub evidence: Vec<String>,
}
