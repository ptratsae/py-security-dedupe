// use crate::normalized::{NormalizedIssue, NormalizedSeverity};
// use serde::Serialize;
// use std::collections::HashMap;
// use std::fs;
// use std::path::Path;

// #[derive(Serialize)]
// pub struct Report {
//     pub metadata: ReportMetadata,
//     pub statistics: ScanStatistics,
//     pub findings: Vec<NormalizedIssue>,
// }

// #[derive(Serialize)]
// pub struct ReportMetadata {
//     pub timestamp: String,
//     pub analyzers_used: Vec<String>,
//     pub input_path: String,
//     pub severity_filter: String,
// }

// #[derive(Serialize)]
// pub struct ScanStatistics {
//     pub total_raw_findings: usize,
//     pub total_deduplicated_findings: usize,
//     pub duplicate_reduction_rate: f64,
//     pub findings_by_severity: HashMap<String, usize>,
// }

// impl Report {
//     pub fn new(
//         findings: Vec<NormalizedIssue>,
//         total_raw_findings: usize,
//         total_deduplicated_findings: usize,  // Accept this as a parameter instead of recalculating
//         analyzers_used: Vec<String>,
//         input_path: String,
//         severity_filter: String,
//     ) -> Self {
//         let duplicate_reduction_rate = if total_raw_findings > 0 {
//             ((total_raw_findings - total_deduplicated_findings) as f64 / total_raw_findings as f64) * 100.0
//         } else {
//             0.0
//         };

//         // Count findings by severity (from filtered findings)
//         let mut findings_by_severity: HashMap<String, usize> = HashMap::new();
//         for finding in &findings {
//             let severity_str = format!("{:?}", finding.severity);
//             *findings_by_severity.entry(severity_str).or_insert(0) += 1;
//         }

//         let timestamp = chrono::Utc::now().to_rfc3339();

//         Report {
//             metadata: ReportMetadata {
//                 timestamp,
//                 analyzers_used,
//                 input_path,
//                 severity_filter,
//             },
//             statistics: ScanStatistics {
//                 total_raw_findings,
//                 total_deduplicated_findings,
//                 duplicate_reduction_rate,
//                 findings_by_severity,
//             },
//             findings,
//         }
//     }

//     pub fn export_to_json(&self, output_path: &Path) -> Result<(), std::io::Error> {
//         // Ensure parent directory exists
//         if let Some(parent) = output_path.parent() {
//             fs::create_dir_all(parent)?;
//         }

//         let json = serde_json::to_string_pretty(self)
//             .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;

//         fs::write(output_path, json)?;
//         Ok(())
//     }
// }
