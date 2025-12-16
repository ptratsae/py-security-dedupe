use crate::analyzers::Analyzer;
use crate::normalized::{NormalizedIssue, NormalizedSeverity, ScanError};
use crate::{analyzers::SecurityScanner, configs::AppConfig};
use serde::{Deserialize, Serialize};
use std::process::Command;
// --- Public API ---

#[derive(Debug, Serialize)]
pub enum SemgrepScanOutcome {
    Clean,
    Vulnerable(Vec<SemgrepIssue>),
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SemgrepIssue {
    pub check_id: String,
    pub path: String,
    pub start: SemgrepLocation,
    pub end: SemgrepLocation,
    pub extra: SemgrepExtra,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SemgrepLocation {
    pub line: usize,
    pub col: usize,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SemgrepExtra {
    pub message: String,
    pub severity: String, // e.g., "WARNING"
    pub metadata: SemgrepMetadata,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct SemgrepMetadata {
    pub confidence: String, // e.g., "LOW"
    // CWE is an array of strings like "CWE-79: Improper..."
    pub cwe: Option<Vec<String>>,
}
// --- Transformations ---

impl From<SemgrepIssue> for NormalizedIssue {
    fn from(item: SemgrepIssue) -> Self {
        // 1. Extract CWE ID (e.g., parse "79" from "CWE-79: ...")
        let cwe_id = item
            .extra
            .metadata
            .cwe
            .as_ref()
            .and_then(|cwes| cwes.first()) // Take the first CWE string
            .and_then(|s| {
                // Split "CWE-79: ..." -> "CWE-79"
                let code_part = s.split(':').next()?;
                // Remove "CWE-" prefix -> "79"
                let id_str = code_part.strip_prefix("CWE-")?;
                // Parse to integer
                id_str.parse::<usize>().ok()
            })
            .unwrap_or(0); // Default to 0 if no CWE found

        // 2. Construct the NormalizedIssue
        NormalizedIssue::new_single(
            item.path,
            item.start.line,
            item.end.line,
            item.extra.message,
            cwe_id,
            // Use .as_str().into() to use our From<&str> logic
            item.extra.severity.as_str().into(),
            Analyzer::Semgrep,
            item.extra.metadata.confidence.as_str().into(),
        )
    }
}

// --- Private Implementation Details ---

// Wrapper to catch the top-level JSON object
#[derive(Deserialize)]
struct SemgrepReport {
    #[serde(default)]
    results: Vec<SemgrepIssue>, // <--- Deserialize directly into your public struct!
    #[serde(default)]
    errors: Vec<SemgrepError>,
}

// Keep this to handle operational errors (parsing failures, etc.)
#[derive(Deserialize, Debug)]
struct SemgrepError {
    message: String,
    level: String,
    #[serde(default)]
    path: Option<String>,
}

// --- Scanner ---

pub struct SemgrepScanner {
    config: AppConfig,
}

impl SemgrepScanner {
    pub fn new(config: AppConfig) -> Self {
        Self { config }
    }

    pub fn execute_binary(&self) -> Result<SemgrepScanOutcome, ScanError> {
        // TODO: Using split_whitespace is probably a bad idea if the directory to the binary has spaces.
        // Ex: /usr/local/bin/my bandit/bandit
        // Better to enforce that the path to the binary is a single string without spaces, even if that makes using "uv" impossible.
        let mut parts = self.config.semgrep_command.split_whitespace();
        let binary = parts.next().expect("Command string cannot be empty");

        // Robustness Check: Ensure input path actually exists
        if !self.config.input_path.exists() {
            return Err(ScanError::Execution(format!(
                "Input path does not exist: {:?}",
                self.config.input_path
            )));
        }

        let output = Command::new(binary)
            .args(parts)
            .arg("--json") // Force JSON output
            // Note: Semgrep needs a config.
            // If your AppConfig doesn't have a specific rule path, 'auto' is the safest default.
            .arg("--config")
            .arg("auto")
            .arg(self.config.input_path.as_os_str())
            .env("PYTHONIOENCODING", "utf-8")
            .env("PYTHONUTF8", "1")
            .output()?;

        // 1. Handle Critical Crash (Exit Code 2 usually means invalid CLI args or crash)
        if output.status.code() == Some(2) {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            return Err(ScanError::Execution(stderr));
        }

        // 2. Direct Deserialization
        // We decode directly into SemgrepReport, which contains Vec<SemgrepIssue>
        let report: SemgrepReport = match serde_json::from_slice(&output.stdout) {
            Ok(r) => r,
            Err(e) => {
                let stderr = String::from_utf8_lossy(&output.stderr).to_string();
                return Err(ScanError::Execution(format!(
                    "JSON Error: {}. Stderr: {}",
                    e, stderr
                )));
            }
        };

        // 3. Error Check
        if !report.errors.is_empty() {
            let reasons: Vec<String> = report
                .errors
                .iter()
                .map(|e| format!("{} [{}]", e.message, e.level))
                .collect();

            return Err(ScanError::Execution(format!(
                "Semgrep operational errors: {}",
                reasons.join(", ")
            )));
        }

        // 4. Return Results directly
        // No mapping needed! report.results is already Vec<SemgrepIssue>
        if report.results.is_empty() {
            Ok(SemgrepScanOutcome::Clean)
        } else {
            Ok(SemgrepScanOutcome::Vulnerable(report.results))
        }
    }
}

// --- Trait Implementation (The Interface) ---

impl SecurityScanner for SemgrepScanner {
    fn name(&self) -> &'static str {
        "Semgrep"
    }

    fn scan(&self) -> Result<Vec<NormalizedIssue>, ScanError> {
        // CALL THE INTERNAL METHOD HERE
        let report = self.execute_binary()?;

        match report {
            SemgrepScanOutcome::Clean => Ok(vec![]),
            SemgrepScanOutcome::Vulnerable(issues) => {
                // Conversion happens here, cleanly separated
                let normalized: Vec<NormalizedIssue> =
                    issues.into_iter().map(NormalizedIssue::from).collect();
                Ok(normalized)
            }
        }
    }
}
