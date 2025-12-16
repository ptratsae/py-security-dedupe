mod deterministic;
mod llm;

use tracing::debug;

// use crate::normalized::NormalizedIssue;
// use std::collections::HashMap;
use crate::normalized::{NormalizedIssue, NormalizedSeverity};
use serde::{Deserialize, Serialize};

use uuid::Uuid;

pub use deterministic::DeterministicDeduper;
pub use llm::LlmDeduper;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeduplicatedIssue {
    pub id: Uuid,

    // Aggregated Fields (The "Source of Truth" for the group)
    pub cwe_id: usize,
    pub file_path: String,
    pub start_line: usize,
    pub end_line: usize,
    pub calculated_severity: NormalizedSeverity,
    pub calculated_confidence: f64,

    // The raw data that formed this group
    pub findings: Vec<NormalizedIssue>,
}

impl DeduplicatedIssue {
    pub fn calculate_confidence(&mut self, total_tools_run: usize) {
        let tool_agreement_score = self.calculate_tool_agreement_score(total_tools_run);
        let severity_score = self.calculated_severity.get_score();
        let cwe_agreement_score = self.calculate_cwe_agreement_score();
        let location_overlap_score = self.calculate_location_overlap_score();

        self.calculated_confidence = 0.4 * tool_agreement_score
            + 0.25 * severity_score
            + 0.2 * cwe_agreement_score
            + 0.15 * location_overlap_score;

        debug!(
            "Calculated confidence for DeduplicatedIssue CWE-{} at line {}: {:.4} (Tool Agreement: {:.4}, Severity: {:.4}, CWE Agreement: {:.4}, Location Overlap: {:.4})",
            self.cwe_id,
            self.start_line,
            self.calculated_confidence,
            tool_agreement_score,
            severity_score,
            cwe_agreement_score,
            location_overlap_score
        );
    }

    fn calculate_tool_agreement_score(&self, total_tools_run: usize) -> f64 {
        if total_tools_run == 0 {
            return 0.0;
        }
        let mut unique_tools = std::collections::HashSet::new();
        for finding in &self.findings {
            unique_tools.insert(format!("{:?}", finding.analyzer));
        }

        let score = unique_tools.len() as f64 / total_tools_run as f64;
        // Clamp to 1.0 just in case
        if score > 1.0 { 1.0 } else { score }
    }

    fn calculate_cwe_agreement_score(&self) -> f64 {
        if self.findings.is_empty() {
            return 0.0;
        }

        let first_cwe = self.findings[0].cwe_id;
        let all_same = self.findings.iter().all(|f| f.cwe_id == first_cwe);

        if all_same { 1.0 } else { 0.4 }
    }

    fn calculate_location_overlap_score(&self) -> f64 {
        if self.findings.is_empty() {
            return 0.0;
        }

        // We compare each finding against the group's "source of truth" location
        let mut total_score = 0.0;

        for finding in &self.findings {
            if finding.problematic_file_path != self.file_path {
                // Different file - 0.0
                continue;
            }

            // Check line overlap
            // "Exact same file & line 1.0"
            // "Same file, + or - 5 lines 0.8"
            // "Same file, but > 5 lines 0.5"

            // We'll compare start_line for simplicity.

            let diff = (finding.start_line as isize - self.start_line as isize).abs();

            let score = if diff == 0 {
                1.0
            } else if diff <= 5 {
                0.8
            } else {
                0.5
            };

            total_score += score;
        }

        total_score / self.findings.len() as f64
    }
}

pub trait DeduplicationStrategy {
    fn deduplicate(&self, issues: Vec<NormalizedIssue>) -> Vec<DeduplicatedIssue>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzers::Analyzer;
    use crate::normalized::{NormalizedConfidence, NormalizedIssue, NormalizedSeverity};

    fn create_test_issue(
        analyzer: Analyzer,
        severity: NormalizedSeverity,
        cwe_id: usize,
        file_path: &str,
        start_line: usize,
    ) -> NormalizedIssue {
        NormalizedIssue::new_single(
            file_path.to_string(),
            start_line,
            start_line,
            "test message".to_string(),
            cwe_id,
            severity,
            analyzer,
            NormalizedConfidence::High,
        )
    }

    #[test]
    fn test_calculate_confidence_perfect_match() {
        // 2 tools run, both found it. Same CWE, same location. Critical severity.
        let issue1 = create_test_issue(
            Analyzer::Bandit,
            NormalizedSeverity::Critical,
            89,
            "test.py",
            10,
        );
        let issue2 = create_test_issue(
            Analyzer::Semgrep,
            NormalizedSeverity::Critical,
            89,
            "test.py",
            10,
        );

        let mut group = DeduplicatedIssue {
            id: Uuid::new_v4(),
            cwe_id: 89,
            file_path: "test.py".to_string(),
            start_line: 10,
            end_line: 10,
            calculated_severity: NormalizedSeverity::Critical,
            calculated_confidence: 0.0,
            findings: vec![issue1, issue2],
        };

        // Tool Agreement: 2/2 = 1.0 -> 0.4 * 1.0 = 0.4
        // Severity: Critical = 1.0 -> 0.25 * 1.0 = 0.25
        // CWE Agreement: Same = 1.0 -> 0.2 * 1.0 = 0.2
        // Location Overlap: Exact = 1.0 -> 0.15 * 1.0 = 0.15
        // Total: 0.4 + 0.25 + 0.2 + 0.15 = 1.0

        group.calculate_confidence(2);
        assert!((group.calculated_confidence - 1.0).abs() < 1e-6);
    }

    #[test]
    fn test_calculate_confidence_partial_match() {
        // 4 tools run, 2 found it. Different CWE. Location offset 3 lines. Medium severity.
        let issue1 = create_test_issue(
            Analyzer::Bandit,
            NormalizedSeverity::Medium,
            89,
            "test.py",
            10,
        );
        let issue2 = create_test_issue(
            Analyzer::Semgrep,
            NormalizedSeverity::Medium,
            79,
            "test.py",
            13,
        ); // 3 lines diff

        let mut group = DeduplicatedIssue {
            id: Uuid::new_v4(),
            cwe_id: 89,
            file_path: "test.py".to_string(),
            start_line: 10,
            end_line: 10,
            calculated_severity: NormalizedSeverity::Medium,
            calculated_confidence: 0.0,
            findings: vec![issue1, issue2],
        };

        // Tool Agreement: 2/4 = 0.5 -> 0.4 * 0.5 = 0.2
        // Severity: Medium = 0.5 -> 0.25 * 0.5 = 0.125
        // CWE Agreement: Different = 0.4 -> 0.2 * 0.4 = 0.08
        // Location Overlap:
        //   Issue 1: diff 0 -> 1.0
        //   Issue 2: diff 3 -> 0.8
        //   Avg: 0.9 -> 0.15 * 0.9 = 0.135
        // Total: 0.2 + 0.125 + 0.08 + 0.135 = 0.54

        group.calculate_confidence(4);
        assert!(
            (group.calculated_confidence - 0.54).abs() < 1e-6,
            "Expected 0.54, got {}",
            group.calculated_confidence
        );
    }
}
