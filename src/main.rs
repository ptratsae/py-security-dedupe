mod analyzers;
mod configs;
mod dedupers;
mod executor;
mod normalized;
mod report;
use crate::configs::AppConfig;
use crate::configs::Cli;
// use crate::dedupe::{DEFAULT_LINE_TOLERANCE, DEFAULT_MESSAGE_SIMILARITY, dedupe_findings};
use crate::dedupers::{DeduplicationStrategy, DeterministicDeduper, LlmDeduper};
use crate::executor::CommandExecutor;
use crate::executor::ScanResult;
// use crate::report::Report;
use chrono::Local;
use clap::Parser;
use tracing::error;
// use std::os::linux::raw;
use std::path::PathBuf;
use tracing::Level;
use tracing::{debug, info};
// use tracing_subscriber::filter::combinator::Not;
// use dedupers::llm_hello_world;

fn main() {
    // Load environment variables from .env file
    dotenvy::dotenv().ok();

    // llm_hello_world();
    // return;

    let cli = Cli::parse();
    // println!("{:#?}", cli);
    let command = cli.command;

    // cli.execute();

    // 1. Build the Config independently of the command
    // This config is now ready to be used by ANY subcommand that needs it.
    let config = AppConfig::build(&cli.global_args);
    let verbose = config.verbose;
    let log_level = if verbose { Level::DEBUG } else { Level::INFO };
    tracing_subscriber::fmt().with_max_level(log_level).init();

    debug!("Starting up the application...");

    debug!("Loaded Config: {:#?}", config);

    let executor = CommandExecutor::init(config.clone(), command);
    let command_result = executor.run();

    match command_result {
        executor::CommandResult::ScanCommandResult(all_normalized_issues) => {
            let raw_issues_count = all_normalized_issues.len() as f64;
            info!(
                "Total normalized issues collected from all scanners: {}",
                raw_issues_count
            );
            debug!("Normalized Issues: {:#?}", all_normalized_issues);

            let strategy: Box<dyn DeduplicationStrategy> = if config.use_llm_deduper {
                let api_key = match std::env::var("LLM_KEY").ok() {
                    Some(key) => {
                        info!("LLM API Key found. LLM Deduper can be used.");
                        key
                    }
                    None => {
                        error!("No LLM API Key found. Exiting.");
                        return;
                    }
                };

                Box::new(LlmDeduper {
                    api_key,
                    prompt: config.llm_prompt.clone(),
                })
            } else {
                Box::new(DeterministicDeduper {
                    line_tolerance: config.line_tolerance,
                    text_similarity_threshold: config.text_similarity_threshold,
                })
            };

            // Run logic
            let mut deduplicated_issues = strategy.deduplicate(all_normalized_issues);

            // Calculate confidence for each group
            let total_tools_run = config.analyzers.len();
            for issue in &mut deduplicated_issues {
                issue.calculate_confidence(total_tools_run);
            }

            info!(
                "Reduced raw findings to {} unique issues.",
                deduplicated_issues.len()
            );

            let deduplicated_issues_count = deduplicated_issues.len() as f64;
            let duplicate_reduction_rate = if raw_issues_count == 0.0 {
                0.0
            } else {
                ((raw_issues_count - deduplicated_issues_count) / raw_issues_count) * 100.0
            };
            let scan_result = ScanResult {
                configuration_used: config.clone(),
                findings: deduplicated_issues,
                total_raw_findings: raw_issues_count as usize,
                total_deduplicated_findings: deduplicated_issues_count as usize,
                duplicate_reduction_rate,
                severity_filter: config.severity.clone(),
            };

            let mut sorted_scan_result = scan_result;
            match config.sort_by {
                configs::SortBy::Severity => sorted_scan_result.sort_findings_by_severity(),
                configs::SortBy::Path => sorted_scan_result.sort_findings_by_file_path_and_line(),
            }

            let mut filtered_scan_result = sorted_scan_result;
            // Apply severity filter
            filtered_scan_result.filter_findings_by_severity(&config.severity);

            filtered_scan_result.print_summary();

            // Export report to JSON
            let current_time_and_date = Local::now().format("%Y-%m-%d-%H-%M-%S").to_string();

            let output_file = PathBuf::from(&config.output_path)
                .join(format!("{}-deduped-report.json", current_time_and_date));

            match filtered_scan_result.export_to_json(output_file.as_path()) {
                Ok(_) => info!("Report exported to: {:?}", config.output_path),
                Err(e) => info!("Failed to export report: {}", e),
            }
        }
        executor::CommandResult::VersionCommandResult(version) => {
            info!("Version: {}", version);
        }
        executor::CommandResult::InitCommandResult => {
            info!("Initialization completed successfully.");
        }
    }
}
