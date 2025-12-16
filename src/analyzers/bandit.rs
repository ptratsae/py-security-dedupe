use crate::analyzers::Analyzer;
use crate::normalized::ScanError;
use crate::{analyzers::SecurityScanner, configs::AppConfig, normalized::NormalizedIssue};
use anyhow::Result;
use serde::Deserialize;
use std::process::Command;
// Recommended over bare Result if using thiserror
use tracing::debug;
use tracing::warn;
// --- Public API (Only the Scanner Struct) ---

pub struct BanditScanner {
    config: AppConfig,
}

impl BanditScanner {
    pub fn new(config: AppConfig) -> Self {
        Self { config }
    }

    /// Internal logic: This is NOT the trait method.
    fn execute_binary(&self) -> Result<BanditScanOutcome, ScanError> {
        // TODO: Using split_whitespace is probably a bad idea if the directory to the binary has spaces.
        // Ex: /usr/local/bin/my bandit/bandit
        // Better to enforce that the path to the binary is a single string without spaces, even if that makes using "uv" impossible.
        let mut parts = self.config.bandit_command.split_whitespace();
        let binary = parts
            .next()
            .ok_or_else(|| ScanError::Execution("Command string cannot be empty".to_string()))?;

        if !self.config.input_path.exists() {
            return Err(ScanError::Execution(format!(
                "Input path does not exist: {:?}",
                self.config.input_path
            )));
        }

        // Construct the command builder
        let mut cmd = Command::new(binary);

        cmd.args(parts)
            .arg("-f")
            .arg(self.config.output_format.as_ref())
            .arg("-r")
            .arg(self.config.input_path.as_os_str())
            .env("PYTHONIOENCODING", "utf-8")
            .env("PYTHONUTF8", "1");

        debug!("DEBUG: Executing command: {:?}", cmd);

        // Execute it
        let output = cmd
            .output()
            .map_err(|e| ScanError::Execution(format!("Failed to spawn bandit: {}", e)))?;

        // Handle Critical Execution Failures
        if output.status.code() == Some(2) {
            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
            return Err(ScanError::Execution(format!("Bandit crash: {}", stderr)));
        }

        // Parse JSON Output
        // Try direct parse first. If it fails, attempt to find the first JSON payload in stdout
        let raw_report: RawBanditReport = match serde_json::from_slice(&output.stdout) {
            Ok(r) => r,
            Err(first_err) => {
                // Attempt to recover by searching for the first '{' or '[' in stdout
                let stdout = &output.stdout;
                if let Some(pos) = stdout.iter().position(|b| *b == b'{' || *b == b'[') {
                    let slice = &stdout[pos..];
                    match serde_json::from_slice(slice) {
                        Ok(r2) => r2,
                        Err(e2) => {
                            let stderr = String::from_utf8_lossy(&output.stderr).to_string();
                            let sample = String::from_utf8_lossy(&stdout[..stdout.len().min(512)])
                                .to_string();
                            return Err(ScanError::Execution(format!(
                                "JSON Error (recover failed): first={} second={}. Stderr: {}. Stdout snippet: {}",
                                first_err, e2, stderr, sample
                            )));
                        }
                    }
                } else {
                    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
                    let sample =
                        String::from_utf8_lossy(&output.stdout[..output.stdout.len().min(512)])
                            .to_string();
                    return Err(ScanError::Execution(format!(
                        "JSON Error: {}. Stderr: {}. Stdout snippet: {}",
                        first_err, stderr, sample
                    )));
                }
            }
        };

        // Logic Decision
        if !raw_report.errors.is_empty() {
            let reasons: Vec<String> = raw_report
                .errors
                .iter()
                .map(|e| format!("{}: {}", e.filename, e.reason))
                .collect();

            // If Bandit reported file errors but also returned findings, treat as a warning and continue.
            if raw_report.results.is_empty() {
                // No results -> log a warning and continue gracefully (treat as Clean)
                warn!(
                    "Bandit reported file parsing errors and returned no findings; continuing. Errors: {}",
                    reasons.join(", ")
                );
                return Ok(BanditScanOutcome::Clean);
            } else {
                // There are results; log a warning and continue processing them.
                warn!(
                    "Bandit reported file parsing errors; continuing with available results: {}",
                    reasons.join(", ")
                );
            }
        }

        if raw_report.results.is_empty() {
            Ok(BanditScanOutcome::Clean)
        } else {
            Ok(BanditScanOutcome::Vulnerable(raw_report.results))
        }
    }
}

// --- Trait Implementation (The Interface) ---

impl SecurityScanner for BanditScanner {
    fn name(&self) -> &'static str {
        "Bandit"
    }

    fn scan(&self) -> Result<Vec<NormalizedIssue>, ScanError> {
        // CALL THE INTERNAL METHOD HERE
        let report = self.execute_binary()?;

        match report {
            BanditScanOutcome::Clean => Ok(vec![]),
            BanditScanOutcome::Vulnerable(issues) => {
                debug!("Raw Bandit Issues: {:#?}", issues);

                // Conversion happens here, cleanly separated
                let normalized: Vec<NormalizedIssue> =
                    issues.into_iter().map(NormalizedIssue::from).collect();

                debug!("Normalized Issues: {:#?}", normalized);

                Ok(normalized)
            }
        }
    }
}

// --- Private Implementation Details (Encapsulated) ---
// These are NOT pub. Only BanditScanner needs to know this JSON structure.

#[derive(Debug)] // removed Serialize, we only read this.
enum BanditScanOutcome {
    Clean,
    Vulnerable(Vec<BanditIssue>),
}

#[derive(Deserialize)]
struct RawBanditReport {
    #[serde(default)]
    results: Vec<BanditIssue>,
    #[serde(default)]
    errors: Vec<BanditError>,
}

#[derive(Debug, Deserialize, Clone)]
struct BanditCwe {
    pub id: usize,
    // pub link: String,
}

#[derive(Debug, Deserialize, Clone)]
struct BanditIssue {
    // pub code: String,
    pub filename: String,
    pub issue_confidence: String,
    pub issue_severity: String,
    pub issue_text: String,
    pub line_number: usize,
    pub issue_cwe: BanditCwe,
}

#[derive(Debug, Deserialize)]
struct BanditError {
    pub filename: String,
    pub reason: String,
}

// --- Transformations ---

impl From<BanditIssue> for NormalizedIssue {
    fn from(item: BanditIssue) -> Self {
        NormalizedIssue::new_single(
            item.filename,
            item.line_number,
            item.line_number,
            item.issue_text,
            item.issue_cwe.id, // <--- Correctly passing the integer ID
            item.issue_severity.as_str().into(),
            Analyzer::Bandit,
            item.issue_confidence.as_str().into(),
        )
    }
}

// fn map_bandit_severity(sev: &str) -> NormalizedSeverity {
//     match sev.to_lowercase().as_str() {
//         "high" => NormalizedSeverity::High,
//         "medium" => NormalizedSeverity::Medium,
//         "low" => NormalizedSeverity::Low,
//         _ => NormalizedSeverity::Info,
//     }
// }

// fn map_bandit_confidence(conf: &str) -> f64 {
//     match conf.to_lowercase().as_str() {
//         "high" => 1.0,
//         "medium" => 0.5,
//         "low" => 0.0,
//         _ => 0.0,
//     }
// }
