use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Component {
    pub name: String,
    pub version: String,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SupplyFinding {
    pub component: String,
    pub issue: String,
    pub severity: String,
}

/// Inventory dependencies from a `package.json` (name@version pairs).
pub fn inventory_from_package_json(text: &str) -> Vec<Component> {
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for section in ["dependencies", "devDependencies"] {
        if let Some(map) = value.get(section).and_then(|v| v.as_object()) {
            for (name, version) in map {
                let version = version.as_str().unwrap_or("").to_string();
                let mut hasher = Sha256::new();
                hasher.update(format!("{name}@{version}").as_bytes());
                out.push(Component {
                    name: name.clone(),
                    version,
                    hash: hex_encode(&hasher.finalize()),
                });
            }
        }
    }
    out
}

pub fn audit_components(components: &[Component]) -> Vec<SupplyFinding> {
    components
        .iter()
        .filter(|c| c.version.starts_with('^') || c.version.starts_with('~') || c.version == "*")
        .map(|c| SupplyFinding {
            component: c.name.clone(),
            issue: "floating version range".into(),
            severity: "MEDIUM".into(),
        })
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inventories_dependencies() {
        let components = inventory_from_package_json(r#"{"dependencies":{"left-pad":"^1.0.0"}}"#);
        assert_eq!(components.len(), 1);
        assert_eq!(audit_components(&components).len(), 1);
    }
}
