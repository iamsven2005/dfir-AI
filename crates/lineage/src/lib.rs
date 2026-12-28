use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageNode {
    pub id: String,
    pub kind: String,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageEdge {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageGraph {
    pub nodes: Vec<LineageNode>,
    pub edges: Vec<LineageEdge>,
}

/// Build a human -> agent -> tool -> process -> destination graph.
pub fn build_lineage(agent: &str, tool: &str, destination: &str) -> LineageGraph {
    LineageGraph {
        nodes: vec![
            LineageNode {
                id: "human".into(),
                kind: "human".into(),
                label: "human".into(),
            },
            LineageNode {
                id: "agent".into(),
                kind: "agent".into(),
                label: agent.to_string(),
            },
            LineageNode {
                id: "tool".into(),
                kind: "tool".into(),
                label: tool.to_string(),
            },
            LineageNode {
                id: "destination".into(),
                kind: "destination".into(),
                label: destination.to_string(),
            },
        ],
        edges: vec![
            LineageEdge {
                from: "human".into(),
                to: "agent".into(),
            },
            LineageEdge {
                from: "agent".into(),
                to: "tool".into(),
            },
            LineageEdge {
                from: "tool".into(),
                to: "destination".into(),
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn builds_graph() {
        let graph = build_lineage("claude", "shell", "example.com");
        assert_eq!(graph.nodes.len(), 4);
        assert_eq!(graph.edges.len(), 3);
    }
}
