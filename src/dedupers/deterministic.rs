// use crate::normalized::ScanError;
// // use bandit::BanditScanner;
// use clap::ValueEnum;
// // use semgrep::{SemgrepScanOutcome, SemgrepScanner};
// use serde::{Deserialize, Serialize};
// use strum::Display;
// use thiserror::Error;

use crate::dedupers::{DeduplicatedIssue, DeduplicationStrategy};
use crate::normalized::{NormalizedConfidence, NormalizedIssue, NormalizedSeverity};

use std::collections::HashSet;
// use std::io;
// use std::process::{Command, ExitStatus};
use std::str;
use tracing::debug;
use uuid::Uuid;

pub struct DeterministicDeduper {
    pub line_tolerance: usize,          // e.g., 2 lines difference allowed
    pub text_similarity_threshold: f64, // e.g., 0.85 for Jaro-Winkler
}

impl DeduplicationStrategy for DeterministicDeduper {
    fn deduplicate(&self, issues: Vec<NormalizedIssue>) -> Vec<DeduplicatedIssue> {
        let mut groups: Vec<DeduplicatedIssue> = Vec::new();

        'issue_loop: for issue in issues {
            // DEBUG PRINT: See exactly what the algorithm sees
            let tokens = tokenize_and_clean(&issue.tool_message);
            // println!(
            //     "[DEBUG] Issue {}: Line {}. Tokens: {:?}",
            //     issue.id, issue.start_line, tokens
            // );

            // Check if this issue fits into any existing group
            for group in &mut groups {
                if self.is_match(group, &issue) {
                    // It matches! Add it to the group.
                    group.findings.push(issue);

                    // IMPORTANT: Update the group's "Source of Truth" fields
                    // (e.g. expand the line range, pick the worst severity)
                    update_group_stats(group);

                    continue 'issue_loop;
                }
            }

            // No match found? Create a new group.
            groups.push(DeduplicatedIssue {
                id: Uuid::new_v4(),
                cwe_id: issue.cwe_id,
                file_path: issue.problematic_file_path.clone(),
                start_line: issue.start_line,
                end_line: issue.end_line,
                calculated_severity: issue.severity,
                calculated_confidence: 0.0,
                findings: vec![issue],
            });
        }

        groups
    }
}

impl DeterministicDeduper {
    fn is_match(&self, group: &DeduplicatedIssue, issue: &NormalizedIssue) -> bool {
        // 1. File MUST match
        if group.file_path != issue.problematic_file_path {
            return false;
        }

        // 2. Lines MUST overlap (with tolerance)
        let tolerance = self.line_tolerance as isize;
        let disjoint = (issue.end_line as isize) < (group.start_line as isize - tolerance)
            || (issue.start_line as isize) > (group.end_line as isize + tolerance);

        if disjoint {
            return false;
        }

        // 3. THE FIX: Logic Branching
        // If lines overlap, we still need to verify they are the same topic.

        // A. If CWEs are identical, trust the tools (Fast Path)
        // (Optional: You can disable this if you don't trust tools to use CWEs correctly)
        if group.cwe_id == issue.cwe_id {
            return true;
        }

        // B. If CWEs differ, fallback to Text Similarity (Jaccard)
        // Check against ALL findings in the group to find the single best match
        let (best_score, best_finding) = group
            .findings
            .iter()
            .map(|f| (jaccard_similarity(&f.tool_message, &issue.tool_message), f))
            .max_by(|(score_a, _), (score_b, _)| {
                score_a
                    .partial_cmp(score_b)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .unwrap_or((0.0, &group.findings[0])); // Fallback (shouldn't happen if group not empty)

        if best_score >= self.text_similarity_threshold {
            debug!(
                "Match found by text similarity (Score: {:.4} >= Threshold: {})
                Candidate:  {:?}\n\
                Group Best: {:?}\n\
                Common Tokens: {:?}",
                best_score,
                self.text_similarity_threshold,
                issue.tool_message,
                best_finding.tool_message,
                tokenize_and_clean(&issue.tool_message)
                    .intersection(&tokenize_and_clean(&best_finding.tool_message))
                    .collect::<Vec<_>>()
            );
            return true;
        }

        // Now you have the specific finding that was the "closest call"
        debug!(
            "---- FAILED MATCH (Line {}) ----\n\
            Score: {:.4} (Threshold: {})\n\
            Candidate:  {:?}\n\
            Group Best: {:?}\n\
            Common Tokens: {:?}\n\
            --------------------------------",
            issue.start_line,
            best_score,
            self.text_similarity_threshold,
            tokenize_and_clean(&issue.tool_message), // Show me the tokens!
            tokenize_and_clean(&best_finding.tool_message), // Show me the tokens!
            // Optional: Show the intersection to see what ACTUALLY matched
            tokenize_and_clean(&issue.tool_message)
                .intersection(&tokenize_and_clean(&best_finding.tool_message))
                .collect::<Vec<_>>()
        );

        false
    }
}

/// Calculates Jaccard Index: (Intersection size) / (Union size)
fn jaccard_similarity(s1: &str, s2: &str) -> f64 {
    let tokens1 = tokenize_and_clean(s1);
    let tokens2 = tokenize_and_clean(s2);

    if tokens1.is_empty() && tokens2.is_empty() {
        return 1.0;
    }
    if tokens1.is_empty() || tokens2.is_empty() {
        return 0.0;
    }

    let intersection_count = tokens1.intersection(&tokens2).count();
    let union_count = tokens1.union(&tokens2).count();

    intersection_count as f64 / union_count as f64
}

fn tokenize_and_clean(text: &str) -> HashSet<String> {
    let stop_words: HashSet<&str> = [
        "detected",
        "found",
        "possible",
        "potential",
        "suspected",
        "vector",
        "use",
        "of",
        "in",
        "the",
        "a",
        "an",
        "to",
        "is",
        "be",
        "with",
        "through",
        "vulnerability",
        "issue",
        "problem",
        "error",
        "warning",
        "analysis",
        "scanner",
        "check",
        "rule",
        "code",
        "line",
    ]
    .into();

    text.to_lowercase()
        // Keep alphanumeric but replace punctuation with spaces
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect::<String>()
        .split_whitespace()
        .filter(|w| !stop_words.contains(w) && w.len() > 2) // Skip short junk
        .map(|w| w.to_string())
        .collect()
}

// Helper to keep the struct fields up to date as we add items
fn update_group_stats(group: &mut DeduplicatedIssue) {
    // 1. Update Severity (Take the worst one)
    if let Some(worst) = group
        .findings
        .iter()
        .map(|f| f.severity)
        .max_by_key(|s| (s.get_score() * 100.0) as u64)
    {
        group.calculated_severity = worst;
    }

    // 2. Update Confidence (Take the highest one)
    // if let Some(best) = group
    //     .findings
    //     .iter()
    //     .map(|f| f.confidence)
    //     .max_by_key(|c| (c.get_score() * 100.0) as u64)
    // {
    //     group.calculated_confidence = best;
    // }

    // 3. Update CWE (Optional logic)
    // If we merged different CWEs, maybe we want to pick the most common one,
    // or prioritize "High" severity CWEs. For now, we keep the original group's CWE.
}
