# LogLens AI

[![CI](https://github.com/marcoaval/loglens-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/marcoaval/loglens-ai/actions/workflows/ci.yml)

An AI-powered **security log triage** command-line tool. It reads a security log file and uses a coding
language model (Qwen Coder, or any OpenAI-compatible model) to classify each entry as **BENIGN**,
**SUSPICIOUS**, or **MALICIOUS**, with a severity (1-5) and a one-sentence reason. It processes a whole file
in parallel, saves the results, and can generate a detection rule from what it finds.

## Features
- Classifies each log entry with a label, a 1-5 severity, and a reason.
- Parses the model's JSON reply defensively and falls back to `UNKNOWN` on unusable output.
- Processes a whole log file in batch; one bad line never stops the run.
- Generates a detection rule (Sigma, iptables, or regex) from the suspicious and malicious findings.
- Treats log text as untrusted input and uses a hardened prompt to resist prompt injection.
- Ships with offline unit tests, a Semgrep scan, and a GitHub Actions CI workflow.

## Files
| File | Purpose |
|---|---|
| `logtriage.py` | The command-line tool |
| `test_logtriage.py` | Offline unit tests (fake model, no server or key needed) |
| `requirements.txt` | Runtime and development dependencies |
| `.github/workflows/ci.yml` | CI: runs the tests and a Semgrep scan on every push and pull request |
| `triage_results.csv`, `triage_results.json` | Triage results for a synthetic 200-line SSH authentication log |
| `detection_rule.txt` | Sigma rule generated from those results |
| `DEMO.md` | Walkthrough of the tool running end to end |
| `LogLens_AI_v2.ipynb` | Notebook prototype of the triage, batch, rule and injection-defense code |
| `LogLens_AI.ipynb`, `security_assessment_report.md` | First notebook version and its report from a Windows event log export |

## Requirements
- Python 3.9 or newer
- The packages in `requirements.txt` (`openai` to run the tool; `pytest` and `semgrep` for development)
- Access to an OpenAI-compatible model endpoint (for example a vLLM server hosting Qwen Coder)

## Setup
```
pip install -r requirements.txt
export QWEN_BASE_URL="http://your-server:8000/v1"
export QWEN_API_KEY="your-api-key"
```
In Windows PowerShell:
```
$env:QWEN_BASE_URL = "http://your-server:8000/v1"
$env:QWEN_API_KEY = "your-api-key"
```
`--base-url`, `--api-key` and `--model` override these per run. Without `--model`, the tool picks the
server's coder model (or its first model).

## Usage
```
python logtriage.py --input ssh_auth_log.txt
python logtriage.py --input ssh_auth_log.txt --output results.csv --json results.json
python logtriage.py --input ssh_auth_log.txt --rule sigma --rule-out rule.txt
```
| Option | Default | Meaning |
|---|---|---|
| `--input`, `-i` | (required) | Log file to assess, one entry per line |
| `--output`, `-o` | `triage_results.csv` | CSV output path |
| `--json` | none | Also write the results as JSON |
| `--limit` | `200` | Maximum number of lines to assess |
| `--max-workers` | `4` | Parallel model requests |
| `--rule` | `none` | Rule format: `none`, `sigma`, `iptables`, `regex` |
| `--rule-out` | `detection_rule.txt` | Rule output path |

Each assessed line is one model request, so `--limit 25` gives a quick trial run.

## Output
The CSV and JSON files hold one record per log entry with `line`, `label`, `severity` and `reason`.
Entries whose reply could not be parsed are labeled `UNKNOWN` with severity 0. The console prints the
number of entries per label.

## Testing
The tests replace the model with a fake function, so they run with no server and no key:
```
python -m pytest
```

## Static analysis (Semgrep)
Semgrep reads the code without running it and reports security issues and risky patterns (SAST):
```
semgrep scan --config auto logtriage.py
```
The CI workflow runs both the tests and Semgrep on every push to `main` and on every pull request.

## Security notes
- The API key and server address are read from environment variables; neither is in the code or the repository.
- Log data is treated as untrusted: the hardened prompt tells the model to ignore instructions and label
  claims inside a log entry, and keeps the entry between data markers.
- The model's reply is parsed as data, validated against the allowed labels, and never executed.

## Acknowledgments
AI helped write this README and the notes.

## License
MIT. See the `LICENSE` file.
