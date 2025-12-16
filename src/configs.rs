use clap::{Args, Parser, Subcommand};

use crate::analyzers::Analyzer;
use crate::normalized::NormalizedSeverity;
use clap::ArgAction;
// use clap::{Parser, Subcommand};
use serde::Deserialize;
use std::fs;
use std::path::PathBuf;
use strum::AsRefStr;

#[derive(
    Clone, Debug, clap::ValueEnum, Deserialize, PartialEq, Eq, AsRefStr, Copy, serde::Serialize,
)]
#[strum(serialize_all = "lowercase")]
pub enum SortBy {
    #[serde(rename = "severity")]
    Severity,
    #[serde(rename = "path")]
    Path,
}

/// 1. The CLI Arguments (Layer 1)
#[derive(Parser, Debug)]
#[command(name = "multi-sec-analyzer")]
pub struct Cli {
    // This extracts all global config flags into their own struct
    #[command(flatten)]
    pub global_args: CliArgs,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Args, Debug)]
pub struct CliArgs {
    #[arg(long, value_enum, value_delimiter = ',')]
    pub analyzers: Option<Vec<Analyzer>>,

    #[arg(long)]
    pub config: Option<PathBuf>,

    #[arg(long)]
    pub severity: Option<NormalizedSeverity>,

    // Note: Using action=SetTrue makes this a boolean flag properly
    #[arg(short='v', long, action = ArgAction::SetTrue)]
    pub verbose: Option<bool>,

    #[arg(long, value_enum)]
    pub output_format: Option<OutputFormat>,

    #[arg(long)]
    pub input_path: Option<PathBuf>,

    #[arg(long)]
    pub output_path: Option<PathBuf>,

    #[arg(long)]
    pub bandit_command: Option<String>,

    #[arg(long)]
    pub semgrep_command: Option<String>,

    #[arg(long)]
    pub line_tolerance: Option<usize>,

    #[arg(long)]
    pub text_similarity_threshold: Option<f64>,

    #[arg(long, action = ArgAction::SetTrue)]
    pub use_llm_deduper: Option<bool>,

    #[arg(long, value_enum)]
    pub sort_by: Option<SortBy>,

    #[arg(long)]
    pub llm_prompt: Option<String>,
}

/// 2. The TOML Config (Layer 2)
#[derive(Debug, Deserialize)]
struct TomlConfig {
    severity: Option<NormalizedSeverity>,
    verbose: Option<bool>,
    analyzers: Option<Vec<Analyzer>>,
    output_format: Option<OutputFormat>,
    input_path: Option<PathBuf>,
    output_path: Option<PathBuf>,
    bandit_command: Option<String>,
    semgrep_command: Option<String>,
    line_tolerance: Option<usize>,
    text_similarity_threshold: Option<f64>,
    use_llm_deduper: Option<bool>,
    sort_by: Option<SortBy>,
    llm_prompt: Option<String>,
}
impl TomlConfig {
    fn default() -> Self {
        TomlConfig {
            severity: None,
            verbose: None,
            analyzers: None,
            output_format: None,
            input_path: None,
            output_path: None,
            bandit_command: None,
            semgrep_command: None,
            line_tolerance: None,
            text_similarity_threshold: None,
            use_llm_deduper: None,
            sort_by: None,
            llm_prompt: None,
        }
    }
}

#[derive(
    Clone, Debug, clap::ValueEnum, Deserialize, PartialEq, Eq, AsRefStr, Copy, serde::Serialize,
)]
#[strum(serialize_all = "lowercase")]
pub enum OutputFormat {
    #[serde(rename = "json")]
    Json,
}

/// 3. The Final Runtime Config (Layer 3)
/// This is what your logic actually consumes. No Options (unless logic requires it).
#[derive(Debug, Clone, serde::Serialize)]
pub struct AppConfig {
    pub severity: NormalizedSeverity,
    pub verbose: bool,
    pub analyzers: Vec<Analyzer>,
    pub output_format: OutputFormat,
    pub input_path: PathBuf,
    pub output_path: PathBuf,
    pub bandit_command: String,
    pub semgrep_command: String,
    pub line_tolerance: usize,
    pub text_similarity_threshold: f64,
    pub use_llm_deduper: bool,
    pub sort_by: SortBy,
    pub llm_prompt: String,
}
impl AppConfig {
    pub const DEFAULT_CONFIG_FILENAME: &'static str = "py-security-dedupe.toml";
    pub const DEFAULT_SEVERITY: NormalizedSeverity = NormalizedSeverity::Info;
    pub const DEFAULT_VERBOSE: bool = false;
    pub const DEFAULT_ANALYZERS: &'static [Analyzer] =
        &[Analyzer::Bandit, Analyzer::Semgrep, Analyzer::Gitleaks];
    pub const DEFAULT_OUTPUT_FORMAT: OutputFormat = OutputFormat::Json;
    pub const DEFAULT_INPUT_PATH: &'static str = ".";
    pub const DEFAULT_OUTPUT_PATH: &'static str = "./scan_report.json";
    pub const DEFAULT_BANDIT_COMMAND: &'static str = "bandit";
    pub const DEFAULT_SEMGREP_COMMAND: &'static str = "semgrep";
    pub const DEFAULT_LINE_TOLERANCE: usize = 3;
    pub const DEFAULT_TEXT_SIMILARITY_THRESHOLD: f64 = 0.1;
    pub const DEFAULT_USE_LLM_DEDUPER: bool = false;
    pub const DEFAULT_SORT_BY: SortBy = SortBy::Severity;
    pub const DEFAULT_LLM_PROMPT: &'static str = "You are a security expert. Group these findings if they represent the same root cause vulnerability.";

    pub fn build(args: &CliArgs) -> Self {
        // 1. Resolve Config Path
        // Priority: CLI Arg -> Default "./config.toml"
        let config_path = args
            .config
            .clone()
            .unwrap_or_else(|| PathBuf::from(Self::DEFAULT_CONFIG_FILENAME));

        // 2. Load TOML (Layer 2)
        // If file doesn't exist, we just default to empty TomlConfig
        let toml_config: TomlConfig = if config_path.exists() {
            let content = fs::read_to_string(&config_path).expect("Failed to read TOML");
            toml::from_str(&content).expect("Failed to parse TOML")
        } else {
            TomlConfig::default()
        };

        // 3. Merge Logic: CLI > TOML > Default (Layer 3)

        // Severity
        let severity = args
            .severity
            .or(toml_config.severity)
            .unwrap_or(Self::DEFAULT_SEVERITY);

        // Verbosity
        // CLI presence (Some(true)) wins.
        // If CLI is None or False, check TOML.
        // Finally default false.
        let verbose = args.verbose.unwrap_or(Self::DEFAULT_VERBOSE)
            || toml_config.verbose.unwrap_or(Self::DEFAULT_VERBOSE);

        let mut analyzers = args
            .analyzers
            .clone()
            .or(toml_config.analyzers)
            .unwrap_or_else(|| Self::DEFAULT_ANALYZERS.to_vec());

        // Deduplicate
        // (This remains necessary in case the user types "--analyzers bandit,bandit")
        analyzers.sort_by(|a, b| format!("{:?}", a).cmp(&format!("{:?}", b)));
        analyzers.dedup();

        let output_format = args
            .output_format
            .or(toml_config.output_format)
            .unwrap_or(Self::DEFAULT_OUTPUT_FORMAT);

        let input_path = args
            .input_path
            .clone()
            .or(toml_config.input_path)
            .unwrap_or_else(|| PathBuf::from(Self::DEFAULT_INPUT_PATH));

        let output_path = args
            .output_path
            .clone()
            .or(toml_config.output_path)
            .unwrap_or_else(|| PathBuf::from(Self::DEFAULT_OUTPUT_PATH));

        let bandit_command = args
            .bandit_command
            .clone()
            .or(toml_config.bandit_command)
            .unwrap_or_else(|| Self::DEFAULT_BANDIT_COMMAND.to_string());

        let semgrep_command = args
            .semgrep_command
            .clone()
            .or(toml_config.semgrep_command)
            .unwrap_or_else(|| Self::DEFAULT_SEMGREP_COMMAND.to_string());

        let line_tolerance = args
            .line_tolerance
            .or(toml_config.line_tolerance)
            .unwrap_or(Self::DEFAULT_LINE_TOLERANCE);

        let text_similarity_threshold = args
            .text_similarity_threshold
            .or(toml_config.text_similarity_threshold)
            .unwrap_or(Self::DEFAULT_TEXT_SIMILARITY_THRESHOLD);

        let use_llm_deduper = args
            .use_llm_deduper
            .or(toml_config.use_llm_deduper)
            .unwrap_or(Self::DEFAULT_USE_LLM_DEDUPER);

        let sort_by = args
            .sort_by
            .or(toml_config.sort_by)
            .unwrap_or(Self::DEFAULT_SORT_BY);

        let llm_prompt = args
            .llm_prompt
            .clone()
            .or(toml_config.llm_prompt)
            .unwrap_or_else(|| Self::DEFAULT_LLM_PROMPT.to_string());

        Self {
            severity,
            verbose,
            analyzers,
            output_format,
            input_path,
            output_path,
            bandit_command,
            semgrep_command,
            line_tolerance,
            text_similarity_threshold,
            use_llm_deduper,
            sort_by,
            llm_prompt,
        }
    }
}
#[derive(Subcommand, Debug)]
pub enum Command {
    /// Run analyzers on a path
    Scan,
    /// Print version
    Version,
    /// Initialize default config file
    Init,
}
