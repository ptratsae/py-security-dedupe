use crate::analyzers::Analyzer;
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::{self, Uuid};

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("IO Error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON Parse Error: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("Scanner Execution Error: {0}")]
    Execution(String),
}

#[derive(Debug, Clone, ValueEnum, Deserialize, Serialize, PartialEq, Eq, Copy, PartialOrd)]
#[serde(rename_all = "lowercase")]
pub enum NormalizedSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}
impl NormalizedSeverity {
    pub fn get_score(&self) -> f64 {
        match self {
            NormalizedSeverity::Critical => 1.0,
            NormalizedSeverity::High => 0.8,
            NormalizedSeverity::Medium => 0.5,
            NormalizedSeverity::Low => 0.2,
            NormalizedSeverity::Info => 0.1,
        }
    }
}
impl From<&str> for NormalizedSeverity {
    fn from(s: &str) -> Self {
        match s.to_uppercase().as_str() {
            // Common / Bandit terms
            "CRITICAL" => NormalizedSeverity::Critical,
            "HIGH" => NormalizedSeverity::High,
            "MEDIUM" => NormalizedSeverity::Medium,
            "LOW" => NormalizedSeverity::Low,

            // Semgrep specific terms
            "ERROR" => NormalizedSeverity::High,
            "WARNING" => NormalizedSeverity::Medium,
            "INFO" => NormalizedSeverity::Info,

            _ => NormalizedSeverity::Info, // Default
        }
    }
}

#[derive(Debug, Clone, ValueEnum, Deserialize, Serialize, PartialEq, Eq, Copy, PartialOrd)]
#[serde(rename_all = "lowercase")]
pub enum NormalizedConfidence {
    Low,
    Medium,
    High,
}
impl NormalizedConfidence {
    pub fn get_score(&self) -> f64 {
        match self {
            NormalizedConfidence::High => 0.9,
            NormalizedConfidence::Medium => 0.5,
            NormalizedConfidence::Low => 0.2,
        }
    }
}
impl From<&str> for NormalizedConfidence {
    fn from(s: &str) -> Self {
        match s.to_uppercase().as_str() {
            "HIGH" => NormalizedConfidence::High,
            "MEDIUM" => NormalizedConfidence::Medium,
            _ => NormalizedConfidence::Low,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedIssue {
    /// Stable ID for the (possibly merged) issue. Can be a UUID or a concatenation of source ids.
    pub id: uuid::Uuid,

    /// Relative path to the problematic file.
    pub problematic_file_path: String,

    /// First line of the problematic range (1-based).
    pub start_line: usize,

    /// Last line of the problematic range (inclusive).
    pub end_line: usize,

    /// Human-readable message from the analyzer (cleaned when possible).
    pub tool_message: String,

    /// CWE identifier, e.g. For "CWE-89" it's 89.
    pub cwe_id: usize,

    /// Normalized severity.
    pub severity: NormalizedSeverity,

    /// Analyzer that contributed to this finding.
    pub analyzer: Analyzer,

    ///
    pub confidence: NormalizedConfidence,
}

impl NormalizedIssue {
    /// Convenience constructor when creating a single-source normalized issue.
    pub fn new_single(
        problematic_file_path: String,
        start_line: usize,
        end_line: usize,
        tool_message: String,
        cwe_id: usize,
        severity: NormalizedSeverity,
        analyzer: Analyzer,
        confidence: NormalizedConfidence,
    ) -> Self {
        let normalized_path = clean_path_string(&problematic_file_path);

        Self {
            id: Uuid::new_v4(),
            problematic_file_path: normalized_path,
            start_line,
            end_line,
            tool_message,
            cwe_id,
            severity,
            analyzer: analyzer,
            confidence,
        }
    }
}

// Helper function to remove ./ and consistently format separators
fn clean_path_string(raw_path: &str) -> String {
    let path = Path::new(raw_path);

    // Iterate over components to remove redundant "." (CurrentDir)
    let components: PathBuf = path
        .components()
        .filter(|c| match c {
            std::path::Component::CurDir => false, // Skip "."
            _ => true,
        })
        .collect();

    // Convert back to string (and handle potential UTF-8 errors safely)
    components.to_string_lossy().to_string()
}
