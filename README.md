# LogLens AI

LogLens AI reads security logs and uses Qwen Coder, or another model with an OpenAI compatible API, to classify each entry as BENIGN, SUSPICIOUS, or MALICIOUS. Each result includes a severity from 1 to 5 and a short reason. Invalid responses and failed requests become UNKNOWN with severity 0.

The command line application builds on my Labs 5 and 6 notebooks. It processes entries in parallel, saves CSV and JSON results, and can generate a Sigma, iptables, or regex detection rule.

## Setup

Use Python 3.12, which is also used by the CI workflow.

```bash
python -m pip install -r requirements.txt
```

Set `QWEN_BASE_URL` to the API endpoint supplied by your model provider. Set `QWEN_API_KEY` privately in your terminal. No server address or key is stored in the Python source. `QWEN_MODEL` is optional; otherwise the application prefers a model with `coder` in its name.

Linux or macOS:

```bash
export QWEN_BASE_URL="https://your-model-server/v1"
read -r -s -p "Qwen API key: " QWEN_API_KEY
export QWEN_API_KEY
printf '\n'
```

In Windows PowerShell, set the endpoint:

```powershell
$env:QWEN_BASE_URL = "https://your-model-server/v1"
```

To enter the key with a hidden prompt on any platform, run the application this way after setting the endpoint:

```bash
python -c "import getpass, os, logtriage; os.environ['QWEN_API_KEY'] = getpass.getpass('Qwen API key: '); raise SystemExit(logtriage.main())" --input examples/ssh_auth_sample.txt --output results.csv --json results.json --limit 25 --rule sigma --rule-out rule.txt
```

The key entered this way lasts only for that Python process. Do not paste a real key into documentation, source files, screenshots, or GitHub.

## Usage

```bash
python logtriage.py --help
python logtriage.py --input examples/ssh_auth_sample.txt
python logtriage.py --input examples/ssh_auth_sample.txt --output results.csv --json results.json --rule sigma --rule-out rule.txt
```

The default limit is 200 nonempty entries, with four parallel requests. Each entry uses a model call, and generating a rule uses one additional call. Use `--limit 25 --max-workers 2` for an initial run. `--model` overrides model discovery.

The application prints a label summary and the paths of generated files. If every entry is UNKNOWN, it writes the diagnostic results and exits with a failure status. It does not claim the run succeeded or generate a rule from failed classifications.

## Tests and static analysis

```bash
python -m pytest -q
semgrep scan --config auto --error logtriage.py
```

The five supplied tests in `test_logtriage.py` and the additional checks in `test_cli.py` use injected fake responses. They need no model server or API key. These tests verify the application behavior, not the quality of a live model's decisions.

GitHub Actions runs the tests and Semgrep on pushes and pull requests. The scan fails CI on findings or scan errors. No Qwen credentials are needed in CI.

## Files

| File | Purpose |
| --- | --- |
| `logtriage.py` | Command line application |
| `test_logtriage.py` | Five instructor supplied offline tests |
| `test_cli.py` | CLI, validation, output, and failure regression tests |
| `examples/ssh_auth_sample.txt` | 200 synthetic entries recovered from the previous lab results |
| `requirements.txt` | Runtime, test, and scan dependencies |
| `.github/workflows/ci.yml` | Automated tests and static analysis |
| `DEMO.md` | Demonstration steps and evidence status |
| `FINISH_CAPSTONE.md` | Remaining live run and submission steps |
| `LogLens_AI.ipynb`, `LogLens_AI_v2.ipynb` | Original notebook versions |
| `triage_results.csv`, `triage_results.json`, `detection_rule.txt` | Existing Lab 6 model outputs, retained as historical examples |

## Security and limitations

Log entries are untrusted data. The classification and rule prompts tell the model to ignore instructions embedded in the entries. Input is encoded as JSON, and model classifications are validated before use. Prompt defenses reduce risk but do not guarantee that a model will resist every attack or classify every event correctly.

Generated rules are saved as text. They are never executed or applied to a firewall. Review and test a rule before using it. The application does not validate a generated Sigma rule against the full Sigma specification.

CSV exports prefix formula like text with an apostrophe to reduce spreadsheet formula injection risk. JSON preserves the original normalized log text. Each input entry is trimmed and capped at 2,000 characters before classification.

Only send logs to a model endpoint you are authorized to use. Use synthetic or properly redacted data for public examples.

## Acknowledgments

Built from my Labs 5 and 6 notebooks and the course capstone scaffold. AI assisted with the conversion, documentation, and regression tests.

## License

MIT. See `LICENSE`.
