mod bandit;
mod semgrep;
use crate::normalized::ScanError;
pub use bandit::BanditScanner;
use clap::ValueEnum;
pub use semgrep::{SemgrepScanOutcome, SemgrepScanner};
use serde::{Deserialize, Serialize};
use strum::Display;
use thiserror::Error;

use core::hash;
use serde::ser::Error;
use std::io;
use std::process::{Command, ExitStatus};
use std::str;

use crate::normalized::NormalizedIssue;

pub trait SecurityScanner {
    /// Returns the name of the scanner (for logging/debugging)
    fn name(&self) -> &'static str;

    /// Runs the tool, parses output, and returns normalized issues.
    /// It handles its own internal "clean" vs "vulnerable" logic.
    fn scan(&self) -> Result<Vec<NormalizedIssue>, ScanError>;
}

#[derive(Debug, Clone, ValueEnum, Serialize, Deserialize, PartialEq, Eq, Copy, Display, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Analyzer {
    Bandit,
    Ruff,
    Semgrep,
    Flake8,
    Gitleaks,
}
