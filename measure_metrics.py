import json
import argparse
from pathlib import Path

def load_json(filepath):
    with open(filepath, 'r') as f:
        return json.load(f)

def is_match(finding, truth_item, line_tolerance=3):
    # Check file path match (fuzzy match to handle relative paths)
    finding_file = finding.get('file_path', '')
    truth_file = truth_item.get('file_path', '')
    
    if not finding_file.endswith(truth_file) and not truth_file.endswith(finding_file):
        return False

    # Check CWE match (if provided in truth)
    if 'cwe_id' in truth_item:
        t_cwe = truth_item['cwe_id']
        f_cwe = finding.get('cwe_id')
        
        # print(f"Checking {finding_file}:{f_start}({f_cwe}) vs {truth_file}:{t_start}({t_cwe})")

        # Direct match
        if t_cwe == f_cwe:
            pass
        # CWE Mappings for equivalent/related vulnerabilities
        elif {t_cwe, f_cwe} <= {78, 95}: # Command Injection
            pass
        elif {t_cwe, f_cwe} <= {326, 327}: # Weak Crypto
            pass
        elif {t_cwe, f_cwe} <= {20, 502}: # Deserialization
            pass
        elif {t_cwe, f_cwe} <= {703, 393}: # Error Handling
            pass
        elif {t_cwe, f_cwe} <= {259, 798}: # Hardcoded Secrets
            pass
        elif {t_cwe, f_cwe} <= {94, 489}: # Debug Mode
            pass
        else:
            return False

    # Check Line match (with tolerance)
    f_start = finding.get('start_line', -1)
    t_start = truth_item.get('start_line', -1)
    
    if abs(f_start - t_start) <= line_tolerance:
        return True
        
    return False

def calculate_metrics(report_path, truth_path):
    report = load_json(report_path)
    truth = load_json(truth_path)
    
    findings = report.get('findings', [])
    ground_truth = truth.get('vulnerabilities', [])
    
    tp = 0
    fp = 0
    fn = 0
    
    # Track which truth items have been matched to avoid double counting
    matched_truth_indices = set()
    
    print(f"\n--- Evaluating Report: {report_path} ---")
    print(f"Total Findings in Report: {len(findings)}")
    print(f"Total True Vulnerabilities: {len(ground_truth)}\n")

    # Calculate TP and FP
    # We want to match findings to the BEST available ground truth, not just the first one.
    # Heuristic:
    # 1. Find all potential matches for each finding.
    # 2. Prioritize matches that are:
    #    a. Not yet matched to another finding (to maximize TP)
    #    b. Closer in line number distance
    #    c. Exact CWE match (vs mapped)
    
    for finding in findings:
        potential_matches = []
        for idx, truth_item in enumerate(ground_truth):
            if is_match(finding, truth_item):
                dist = abs(finding.get('start_line', -1) - truth_item.get('start_line', -1))
                exact_cwe = (finding.get('cwe_id') == truth_item.get('cwe_id'))
                potential_matches.append({
                    'idx': idx,
                    'truth': truth_item,
                    'dist': dist,
                    'exact_cwe': exact_cwe,
                    'already_matched': idx in matched_truth_indices
                })
        
        # Sort matches:
        # 1. Unmatched truths first (False < True)
        # 2. Smaller distance
        # 3. Exact CWE
        potential_matches.sort(key=lambda x: (x['already_matched'], x['dist'], not x['exact_cwe']))

        if potential_matches:
            best_match = potential_matches[0]
            idx = best_match['idx']
            truth_item = best_match['truth']
            
            if idx not in matched_truth_indices:
                tp += 1
                matched_truth_indices.add(idx)
                print(f"[TP] Found expected bug: {truth_item['description']} (Line {finding['start_line']})")
            else:
                print(f"[INFO] Duplicate match for: {truth_item['description']}")
        else:
            fp += 1
            print(f"[FP] Unexpected finding: {finding.get('file_path')} Line {finding.get('start_line')} (CWE-{finding.get('cwe_id')})")

    # Calculate FN (Truths that were never matched)
    for idx, truth_item in enumerate(ground_truth):
        if idx not in matched_truth_indices:
            fn += 1
            print(f"[FN] Missed vulnerability: {truth_item['description']} (Line {truth_item['start_line']})")

    # Calculate Metrics
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1_score = 2 * (precision * recall) / (precision + recall) if (precision + recall) > 0 else 0.0

    print("\n" + "="*30)
    print("       RESULTS       ")
    print("="*30)
    print(f"True Positives (TP):  {tp}")
    print(f"False Positives (FP): {fp}")
    print(f"False Negatives (FN): {fn}")
    print("-" * 30)
    print(f"Precision: {precision:.2f}")
    print(f"Recall:    {recall:.2f}")
    print(f"F1 Score:  {f1_score:.2f}")
    print("="*30)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Calculate Precision/Recall for Security Report")
    parser.add_argument("report", help="Path to the deduped report JSON")
    parser.add_argument("truth", help="Path to the ground truth JSON")
    args = parser.parse_args()
    
    calculate_metrics(args.report, args.truth)
