# LogLens AI

An AI-powered security log triage tool. It reads security log entries and uses a coding language model
(Qwen Coder, or any OpenAI-compatible model) to classify each entry as **BENIGN**, **SUSPICIOUS**, or
**MALICIOUS**, with a severity (1-5) and a one-sentence reason. It processes whole log files in batch and
generates a detection rule from what it finds.

## What it does
- Classifies each log entry (BENIGN / SUSPICIOUS / MALICIOUS) with a 1-5 severity and a reason.
- Returns validated JSON, and processes a whole log file in batch.
- Generates a Sigma detection rule from the suspicious and malicious findings.
- Treats log text as untrusted input and uses a hardened prompt to resist prompt injection.

## Files
| File | Purpose |
|---|---|
| `LogLens_AI_v2.ipynb` | The triage tool, version 2 |
| `triage_results.csv`, `triage_results.json` | Results for a synthetic 200-line SSH authentication log |
| `detection_rule.txt` | Sigma rule generated from those results |
| `LogLens_AI.ipynb` | Version 1, which writes a security assessment report |
| `security_assessment_report.md` | Version 1 report from a Windows event log export |

## Requirements
- Python 3.9 or newer
- The `openai` package (`pip install openai`)
- Access to an OpenAI-compatible model endpoint

## Setup
The model endpoint and key are read from environment variables:

```
export QWEN_BASE_URL="http://your-server:8000/v1"
export QWEN_API_KEY="your-api-key"
```

Without `QWEN_API_KEY`, the notebook asks for the key at a hidden prompt.

## Usage
`LOG_FILE` in `LogLens_AI_v2.ipynb` names the log file (`.txt` or `.csv`, one entry per line). Running the cells
top to bottom assesses the entries and saves the results.

## Security notes
- The API key is read at runtime (`getpass`) or from an environment variable; it is never stored in the notebook.
- Log data is treated as untrusted; the hardened prompt resists instructions hidden in the input.

## Acknowledgments
AI helped write this README and the notes.

## License
MIT. See the `LICENSE` file.
