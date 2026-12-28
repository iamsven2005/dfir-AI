use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalInventory {
    pub source: String,
    pub items: Vec<String>,
}

/// Inventory external evidence sources (cloud, DNS, proxy, K8s).
pub fn inventory(source: &str, items: Vec<String>) -> ExternalInventory {
    ExternalInventory {
        source: source.to_string(),
        items,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inventories() {
        assert_eq!(inventory("dns", vec!["a".into()]).items.len(), 1);
    }
}
