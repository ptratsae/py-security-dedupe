use crate::dedupers::{DeduplicatedIssue, DeduplicationStrategy};
use crate::normalized::NormalizedIssue;

use reqwest::blocking::Client;

use serde_json::json;

use std::collections::HashMap;
use tracing::{debug, error, info};
use uuid::Uuid;

pub struct LlmDeduper {
    pub api_key: String,
    pub prompt: String,
}

impl DeduplicationStrategy for LlmDeduper {
    fn deduplicate(&self, issues: Vec<NormalizedIssue>) -> Vec<DeduplicatedIssue> {
        info!(
            "(LLM) Starting deduplication for {} issues...",
            issues.len()
        );

        if issues.is_empty() {
            return vec![];
        }

        // 1. Prepare Data
        let issue_map: HashMap<String, NormalizedIssue> = issues
            .iter()
            .map(|i| (i.id.to_string(), i.clone()))
            .collect();

        // Minimal payload to save tokens
        let simplified_issues: Vec<serde_json::Value> = issues
            .iter()
            .map(|i| {
                json!({
                    "id": i.id.to_string(),
                    "file": i.problematic_file_path,
                    "lines": format!("{}-{}", i.start_line, i.end_line),
                    "message": i.tool_message,
                })
            })
            .collect();

        // 2. Construct Prompt
        let prompt = format!(
            "{}\n\
             Return a JSON lists of lists of IDs. Example: [[\"id1\", \"id2\"], [\"id3\"]].\n\
             INPUT DATA:\n{}",
            self.prompt,
            serde_json::to_string(&simplified_issues).unwrap()
        );

        debug!("(LLM) Constructed prompt: {}", prompt);

        // 3. Configure Request
        let client = Client::new();
        let model_name = "gemini-2.5-flash";
        let url = format!(
            "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent?key={}",
            model_name, self.api_key
        );

        // We force JSON output mode for reliability
        let body = json!({
            "contents": [{
                "parts": [{ "text": prompt }]
            }],
            "generationConfig": {
                "responseMimeType": "application/json"
            }
        });

        debug!("(LLM) Sending request to {}...", model_name);

        // 4. Send & Handle Network Errors
        let response = match client.post(&url).json(&body).send() {
            Ok(res) => {
                // The network call succeeded, but did the API accept it?
                if !res.status().is_success() {
                    let status = res.status();
                    // Consume the body to read the specific error message from Google
                    let error_text = res
                        .text()
                        .unwrap_or_else(|_| "Could not read error body".to_string());

                    error!("(LLM) API Request Failed!");
                    error!("(LLM) HTTP Status: {}", status);
                    error!("(LLM) Server Response: {}", error_text);

                    return fallback_one_to_one(issues);
                }
                res
            }
            Err(e) => {
                // The network call never reached the server
                error!("(LLM) Network connection failed!");

                if e.is_timeout() {
                    error!("(LLM) Reason: The request timed out.");
                } else if e.is_connect() {
                    error!("(LLM) Reason: Could not connect to the server (DNS/Offline).");
                } else if e.is_decode() {
                    error!("(LLM) Reason: Failed to decode the response body.");
                } else {
                    error!("(LLM) Reason: {}", e);
                }

                // Debug print the full error structure just in case
                debug!("(LLM) Full exception details: {:?}", e);

                return fallback_one_to_one(issues);
            }
        };

        // 5. robust Parsing
        let status = response.status();
        let raw_text = response.text().unwrap_or_default();

        if !status.is_success() {
            error!("(LLM) API Error ({}): {}", status, raw_text);
            return fallback_one_to_one(issues);
        }

        // 6. Decode Response
        let response_json: serde_json::Value = match serde_json::from_str(&raw_text) {
            Ok(j) => j,
            Err(e) => {
                error!("(LLM) Failed to parse outer response JSON: {}", e);
                debug!("(LLM) Raw response: {}", raw_text);
                return fallback_one_to_one(issues);
            }
        };

        // Extract inner content
        let content_text = response_json["candidates"]
            .get(0)
            .and_then(|c| c["content"]["parts"].get(0))
            .and_then(|p| p["text"].as_str())
            .unwrap_or("");

        // 7. Parse the Groups (Should be clean JSON now)
        let groups: Vec<Vec<String>> = match serde_json::from_str(content_text) {
            Ok(g) => g,
            Err(e) => {
                error!("(LLM) Failed to parse ID groups: {}", e);
                debug!("(LLM) Model output: {}", content_text);
                return fallback_one_to_one(issues);
            }
        };

        // 8. Reconstruct Deduplicated Issues
        let mut results = Vec::new();
        for group_ids in groups {
            let mut findings = Vec::new();
            for id in group_ids {
                if let Some(issue) = issue_map.get(&id) {
                    findings.push(issue.clone());
                }
            }
            if findings.is_empty() {
                continue;
            }

            // Pick a representative (e.g., the first one)
            let representative = &findings[0];

            // Optional: Calculate bounding box of lines
            let min_start = findings.iter().map(|f| f.start_line).min().unwrap_or(0);
            let max_end = findings.iter().map(|f| f.end_line).max().unwrap_or(0);

            results.push(DeduplicatedIssue {
                id: Uuid::new_v4(),
                cwe_id: representative.cwe_id,
                file_path: representative.problematic_file_path.clone(),
                start_line: min_start,
                end_line: max_end,
                calculated_severity: representative.severity,
                calculated_confidence: 0.0,
                findings,
            });
        }

        info!(
            "(LLM) Successfully grouped {} issues into {} deduplicated items.",
            issues.len(),
            results.len()
        );
        results
    }
}

fn fallback_one_to_one(issues: Vec<NormalizedIssue>) -> Vec<DeduplicatedIssue> {
    issues
        .into_iter()
        .map(|i| DeduplicatedIssue {
            id: Uuid::new_v4(),
            cwe_id: i.cwe_id,
            start_line: i.start_line,
            end_line: i.end_line,
            file_path: i.problematic_file_path.clone(),
            calculated_severity: i.severity,
            calculated_confidence: 0.0,
            findings: vec![i],
        })
        .collect()
}

pub fn llm_hello_world() {
    // --- DEBUG START: Test LLM Connection ---
    println!("--- DEBUG: Testing Gemini Connection ---");

    // 1. Get Key
    let api_key = std::env::var("LLM_KEY").expect("LLM_KEY must be set in .env");
    let client = reqwest::blocking::Client::new();

    // ---------------------------------------------------------
    // STEP A: List Available Models (To find the correct name)
    // ---------------------------------------------------------
    println!("Step A: Listing available models...");
    let list_url = format!(
        "https://generativelanguage.googleapis.com/v1beta/models?key={}",
        api_key
    );

    match client.get(&list_url).send() {
        Ok(res) => {
            if res.status().is_success() {
                // We parse simply to print clean names, or dump raw if lazy
                let text = res.text().unwrap_or_default();
                println!(
                    "Available Models (Raw JSON snippet): {}",
                    &text[0..500.min(text.len())]
                );
                // Hint: Look for "name": "models/gemini-2.5-flash" in the output
            } else {
                println!("Failed to list models: {}", res.status());
            }
        }
        Err(e) => println!("Network error listing models: {}", e),
    }

    // ---------------------------------------------------------
    // STEP B: Try the request with a newer model (Likely 2.5-flash)
    // ---------------------------------------------------------
    // UPDATED MODEL NAME HERE vvv
    let model_name = "gemini-2.5-flash";

    println!("\nStep B: Testing generateContent with '{}'...", model_name);
    let url = format!(
        "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent?key={}",
        model_name, api_key
    );

    let body = serde_json::json!({
        "contents": [{
            "parts": [{ "text": "This is a hello world for me to check if i can programatically query gemini. Did I succeed?" }]
        }]
    });

    let res = client.post(&url).json(&body).send();

    match res {
        Ok(response) => {
            println!("Status Code: {}", response.status());
            let text = response
                .text()
                .unwrap_or_else(|_| "<Failed to read body>".into());
            println!("Raw Response Body:\n{}", text);
        }
        Err(e) => {
            println!("Network Request Failed: {}", e);
        }
    }

    println!("--- DEBUG: Finished Test ---");
    return;
    // --- DEBUG END ---
}
