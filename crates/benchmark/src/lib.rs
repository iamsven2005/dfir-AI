use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BenchmarkResult {
    pub total: usize,
    pub true_positives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub precision: f64,
    pub recall: f64,
}

/// Score detection results against ground truth.
pub fn score(expected: &[String], found: &[String]) -> BenchmarkResult {
    let true_positives = expected.iter().filter(|e| found.contains(e)).count();
    let false_positives = found.len().saturating_sub(true_positives);
    let false_negatives = expected.len().saturating_sub(true_positives);
    let precision = if found.is_empty() {
        1.0
    } else {
        true_positives as f64 / found.len() as f64
    };
    let recall = if expected.is_empty() {
        1.0
    } else {
        true_positives as f64 / expected.len() as f64
    };
    BenchmarkResult {
        total: expected.len(),
        true_positives,
        false_positives,
        false_negatives,
        precision,
        recall,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn scores_perfect_match() {
        let result = score(&["a".into()], &["a".into()]);
        assert_eq!(result.precision, 1.0);
        assert_eq!(result.recall, 1.0);
    }
}
