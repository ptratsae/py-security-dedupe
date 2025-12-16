use std::path::Path;

use crate::analyzers::{Analyzer, SecurityScanner};
use crate::analyzers::{BanditScanner, SemgrepScanner};
use crate::configs::{AppConfig, Command};
use crate::dedupers::DeduplicatedIssue;
use std::cmp::Ordering;
use std::fs;
// use crate::dedupe::{DEFAULT_LINE_TOLERANCE, DEFAULT_MESSAGE_SIMILARITY, dedupe_findings};
use crate::normalized::{NormalizedIssue, NormalizedSeverity};
use std::fs::{create_dir_all, write};
// use toml::value::Array;
use tracing::{debug, error, info, warn};

#[derive(serde::Serialize)]
pub struct ScanResult {
    pub configuration_used: AppConfig,
    pub findings: Vec<DeduplicatedIssue>,
    pub total_raw_findings: usize,
    pub total_deduplicated_findings: usize,
    pub duplicate_reduction_rate: f64,
    pub severity_filter: NormalizedSeverity,
}
impl ScanResult {
    pub fn filter_findings_by_severity(&mut self, min_severity: &NormalizedSeverity) {
        self.findings
            .retain(|issue| issue.calculated_severity >= *min_severity);
    }

    pub fn sort_findings_by_severity(&mut self) {
        self.findings.sort_by(|a, b| {
            b.calculated_severity
                .partial_cmp(&a.calculated_severity)
                .unwrap_or(Ordering::Equal) // Safer unwrap
        });
    }

    pub fn sort_findings_by_file_path_and_line(&mut self) {
        self.findings.sort_by(|a, b| {
            let path_cmp = a.file_path.cmp(&b.file_path);
            if path_cmp == std::cmp::Ordering::Equal {
                a.start_line.cmp(&b.start_line)
            } else {
                path_cmp
            }
        });
    }

    pub fn print_summary(&self) {
        let final_count = self.findings.len();
        let filtered_count = self.total_deduplicated_findings.saturating_sub(final_count);

        info!("{}", "=".repeat(60));
        info!("SCAN SUMMARY");
        info!("{}", "=".repeat(60));

        info!(
            "Raw findings (from tools):               {}",
            self.total_raw_findings
        );
        info!(
            "Deduplicated findings:                   {}",
            self.total_deduplicated_findings
        );
        info!(
            "Duplicate reduction rate:                {:.2}%",
            self.duplicate_reduction_rate
        );

        info!("{}", "-".repeat(60));

        info!(
            "Findings removed by severity filter:     {}",
            filtered_count
        );
        info!(
            "Final findings (Severity >= {:#?}):      {}",
            self.severity_filter, final_count
        );

        info!("{}", "=".repeat(60));
    }

    pub fn export_to_json(&self, output_path: &Path) -> Result<(), std::io::Error> {
        // Ensure parent directory exists
        if let Some(parent) = output_path.parent() {
            create_dir_all(parent)?;
        }

        let json = serde_json::to_string_pretty(&self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
        write(output_path, json)
    }
}

pub enum CommandResult {
    ScanCommandResult(Vec<NormalizedIssue>),
    VersionCommandResult(String),
    InitCommandResult,
}

pub struct CommandExecutor {
    pub command: Command,
    pub app_config: AppConfig,
}

impl CommandExecutor {
    pub fn init(app_config: AppConfig, command: Command) -> Self {
        CommandExecutor {
            app_config,
            command,
        }
    }

    pub fn run(self) -> CommandResult {
        match self.command {
            Command::Scan => {
                let result = self.execute_scanners();
                CommandResult::ScanCommandResult(result)
            }
            Command::Version => {
                info!("{}", env!("CARGO_PKG_VERSION"));
                CommandResult::VersionCommandResult(env!("CARGO_PKG_VERSION").to_string())
            }
            Command::Init => {
                debug!("Initialization command invoked.");

                let config_filename = "py-security-dedupe.toml";
                let path = Path::new(config_filename);

                if path.exists() {
                    info!(
                        "Configuration file '{}' already exists. Exiting.",
                        config_filename
                    );
                    // Return immediately as requested
                    return CommandResult::InitCommandResult;
                }

                let default_config = r#"# General settings
severity = "info" # Options: "info", "low", "medium", "high", "critical"
analyzers = ["bandit", "semgrep"] # Options: "bandit", "semgrep"
verbose = false # Options: true, false

# Input settings
input_path = "./python_code_to_test_with/src/examples/shelve_open.py"

# Output settings
output_format = "json"
output_path = "./deduped_reports/"

# Analyzer commands
bandit_command = "uv run bandit"
semgrep_command = "uv run semgrep"

# Deterministic deduplication settings
line_tolerance = 3
text_similarity_threshold = 0.1

# LLM deduplication settings
use_llm_deduper = false # Options: true, false

# Sorting
sort_by = "severity" # Options: "severity", "path"
"#;

                match fs::write(path, default_config) {
                    Ok(_) => info!("Created default configuration file: {}", config_filename),
                    Err(e) => error!("Failed to create configuration file: {}", e),
                }

                CommandResult::InitCommandResult
            }
        }
    }

    /// Internal method to orchestrate the generic scanners.
    fn execute_scanners(&self) -> Vec<NormalizedIssue> {
        let mut all_issues = Vec::new();

        // 1. Resolve Scanners (The Factory Logic)
        let active_scanners = self.resolve_scanners();

        if active_scanners.is_empty() {
            warn!("No active analyzers configured.");
            return all_issues;
        }

        // 2. The Generic Loop
        for scanner in active_scanners {
            info!("Running analyzer: {}", scanner.name());

            // We treat every scanner exactly the same here.
            match scanner.scan() {
                Ok(issues) => {
                    if issues.is_empty() {
                        info!("SUCCESS: {} completed with no findings.", scanner.name());
                    } else {
                        warn!(
                            "WARNING: {} detected {} potential issues.",
                            scanner.name(),
                            issues.len()
                        );

                        // Collect for final output/deduplication
                        all_issues.extend(issues);
                    }
                }
                Err(e) => {
                    // Robustness: One scanner failing should not crash the whole pipeline.
                    // We log critical error and continue to the next one.
                    error!("CRITICAL: {} failed to execute.", scanner.name());
                    error!("Reason: {}", e);
                }
            }
        }

        all_issues
    }

    /// Factory method: Converts Config Enums into Trait Objects
    fn resolve_scanners(&self) -> Vec<Box<dyn SecurityScanner>> {
        let mut scanners: Vec<Box<dyn SecurityScanner>> = Vec::new();

        for analyzer in &self.app_config.analyzers {
            match analyzer {
                Analyzer::Bandit => {
                    scanners.push(Box::new(BanditScanner::new(self.app_config.clone())));
                }
                Analyzer::Semgrep => {
                    scanners.push(Box::new(SemgrepScanner::new(self.app_config.clone())));
                }
                // Handle non-implemented scanners gracefully
                Analyzer::Gitleaks => warn!("Skipping Gitleaks (Not implemented)"),
                Analyzer::Flake8 => warn!("Skipping Flake8 (Not implemented)"),
                Analyzer::Ruff => warn!("Skipping Ruff (Not implemented)"),
            }
        }

        scanners
    }
}
