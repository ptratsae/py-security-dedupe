use serde::Deserialize;

#[derive(Debug, Deserialize, serde::Serialize)]
pub struct GitleaksReport {
    // Gitleaks output can be an array of findings; to keep it flexible we deserialize into a Vec<Value>
    pub findings: Vec<serde_json::Value>,
}

use crate::analyzers::common::{ScanError, run_process_and_parse_json};
use crate::analyzers::gitleaks::models::GitleaksReport;
use std::process::{Command, ExitStatus};

pub fn run_gitleaks_scan(target_path: &str) -> Result<(ExitStatus, GitleaksReport), ScanError> {
    let mut cmd = Command::new("gitleaks");
    cmd.arg("detect")
        .arg("--source")
        .arg(target_path)
        .arg("--report-format")
        .arg("json");

    let (status, value) = run_process_and_parse_json(&mut cmd)?;
    let report: GitleaksReport = serde_json::from_value(value)?;

    Ok((status, report))
}
