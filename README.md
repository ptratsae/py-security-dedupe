# py-security-dedupe

**Unified Static Analysis, Deduplication, and Prioritization CLI**

Modern secure software engineering often requires multiple static analysis tools (Semgrep, Bandit, etc.) to maximize detection. However, running multiple analyzers creates noise: duplicate alerts, inconsistent formats, and developer overload.

**py-security-dedupe** is a CLI pipeline that runs multiple static analyzers, merges their results, removes duplicates, and outputs a clean, prioritized list of security alerts.

## Key Features

- **Multi-Scanner Orchestration:** Runs Bandit, Semgrep, and others in parallel.
- **Normalization:** Converts disparate tool outputs into a unified JSON structure.
- **Deduplication:** Merges overlapping findings based on file, line, and CWE.
- **Prioritization:** (In Progress) Scores findings based on tool agreement and severity.

---

## Prerequisites

This tool acts as an orchestrator. You must have the underlying scanners installed and accessible in your path (or configured via `uv` as seen in the config).

```bash
# Example: Install scanners via pip/uv
pip install bandit semgrep
# OR
uv pip install bandit semgrep
```

---

## Configuration

The tool processes configuration in the following order of priority (highest to lowest):

1.  **CLI Arguments**: Flags passed directly to the command override everything else.
2.  **Configuration File**: Looks for `py-security-dedupe.toml` in the current directory (or a path provided via `--config`).
3.  **Defaults**: Hardcoded application defaults.

### 1\. Example Configuration File (`py-security-dedupe.toml`)

```toml
# General Settings
severity = "high"             # Options: critical, high, medium, low, info
verbose = true
output_format = "json"        # Options: json, table
output_path = "./deduped_reports/"
input_path = "./src"          # Target directory to scan

# Analyzer Settings
analyzers = ["bandit", "semgrep"]

# Command Overrides (Optional)
# Useful if you run tools via 'uv', 'poetry', or docker wrappers
bandit_command = "uv run bandit"
semgrep_command = "uv run semgrep"
```

### 2\. Default Values

If no config is provided and no flags are set, the tool uses:

| Setting           | Default Value             |
| :---------------- | :------------------------ |
| **Analyzers**     | Bandit, Semgrep, Gitleaks |
| **Severity**      | Info (Show all)           |
| **Input Path**    | `.` (Current Directory)   |
| **Output Path**   | `./scan_report.json`      |
| **Output Format** | JSON                      |
| **Bandit Cmd**    | `bandit`                  |
| **Semgrep Cmd**   | `semgrep`                 |

---

## Usage

### Basic Command Structure

```bash
# If installed as a binary
py-security-dedupe [OPTIONS] <COMMAND>

# If running via Cargo
cargo run -- [OPTIONS] <COMMAND>
```

### Examples

**1. Basic Scan**
Run defaults against a specific file or directory.

```bash
# Scan a specific directory
cargo run -- --input-path ./python_code_to_test_with/src/examples/ scan

# Scan a specific file
cargo run -- --input-path ./python_code_to_test_with/src/examples/markupsafe_markup_xss.py scan

# Scan directory with JSON report
cargo run -- --input-path ./python_code_to_test_with/src/examples/ --output-path ./results/report.json scan
```

**2. Filter by Severity**
Only report findings that are `high` or `critical`. This overrides config file settings.

```bash
# Syntax: --severity <LEVEL>
cargo run -- --severity high --input-path ./python_code_to_test_with/src/examples/ scan
```

**3. Run Specific Analyzers**
Disable the default set and run _only_ the specified tools.

```bash
# Syntax: --analyzers <LIST>
cargo run -- --analyzers bandit,semgrep --input-path ./python_code_to_test_with/src/examples/ scan
```

**4. Use a Custom Configuration File**
Load settings from a specific TOML file.

```bash
# Syntax: --config <PATH>
cargo run -- --config ./configs/ci-config.toml scan
```

**5. Custom Output Location (JSON Export)**

```bash
# Syntax: --output-path <PATH> --output-format <FORMAT>
cargo run -- --output-path ./results/report.json --output-format json --input-path ./python_code_to_test_with/src/examples/ scan
```

---

## How It Works (Architecture)

1.  **Configuration Loading:** The Executor initializes by merging defaults, the TOML file, and CLI arguments.
2.  **Orchestration:** The `ScanExecutor` spins up the active scanners (e.g., `BanditScanner`, `SemgrepScanner`).
3.  **Execution:** Each scanner runs the underlying binary via `std::process::Command`, capturing `stdout` and `stderr`.
4.  **Normalization:** The raw output (usually JSON) from each tool is parsed and converted into a `NormalizedIssue` struct, mapping tool-specific severities to a unified scale.
5.  **Deduplication & Aggregation:** Issues are collected, grouped by CWE/Filename/Line, and duplicates are removed.
6.  **Reporting:** The cleaned list is presented to the user via CLI or saved to a file.

---

## Development Roadmap

| Status | Task                         | Description                                                                                                |
| :----- | :--------------------------- | :--------------------------------------------------------------------------------------------------------- |
| ✅     | **CLI Runner**               | Basic CLI structure and arguments parsing.                                                                 |
| ✅     | **Tool Integration**         | Support for Bandit and Semgrep.                                                                            |
| ✅     | **Result Parsing**           | Robust error handling for tool failures and JSON parsing.                                                  |
| ✅     | **Deduplication**            | Logic to remove overlapping findings (File/Line/CWE).                                                      |
| ✅     | **Normalization**            | Unified schema (path, line, severity, confidence).                                                         |
| ⚠️     | **Prioritization (partial)** | Scoring implemented but still simplified; needs refinement (tool counts, CWE agreement, location scoring). |
| ✅     | **Reporting**                | Final human-readable CLI table output and file export refinement.                                          |
| ❌     | **Evaluation**               | Measure effectiveness (precision, recall, noise reduction)                                                 |

# How to run the analyzers without py-security-dedupe

## Bandit

```sh
uv run bandit -f json python_code_to_test_with/src/examples/pycrypto.py
```

## Semgrep

```sh
uv run semgrep -- --json --config auto python_code_to_test_with/src/examples/markupsafe_markup_xss.py
```

# Challenges

- Had to make sure we normalize the paths. "./myfile.py" is the same as "myfile.py"

# LLM Deduper

To enable the LLM-based deduplication, set `use_llm_deduper = true` in your `py-security-dedupe.toml` configuration file. You can also customize the prompt used for the LLM by modifying the `llm_prompt` field in the configuration file.

Make sure you have access to an LLM API key for gemini.
This can be done easily trough [google's AI studio platform](https://aistudio.google.com), and it's free to use up to 15 requests per minute, without setting up a payment method.

Make sure to copy the `.env.example` to `.env` and replace the `MyKey` with your actual API key.

# Evaluation

We use folder `project/python_code_to_test_with/hand_crafted_vulnerable_code/ to test advanced deduplication scenarios. Using the ground truth in `ground_truth.md`, you can evaluate how well the deduplication is working by running

python3 measure_metrics.py deduped_reports/reportname ground_truth.json
