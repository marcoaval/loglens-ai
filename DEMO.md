# Demo

A walkthrough of LogLens AI running end to end: the command-line options, a full triage run with a
generated Sigma rule, the unit tests, and the Semgrep scan. Each step below shows the command and a
screenshot of its output.

## 1. Command-line options
```
python logtriage.py --help
```
![logtriage --help output](docs/demo/1_help.png)

## 2. Triage a 200-line SSH authentication log and generate a Sigma rule
The model endpoint and key come from `QWEN_BASE_URL` and `QWEN_API_KEY`.
```
python logtriage.py --input ssh_auth_log.txt --output triage_results.csv --json triage_results.json --rule sigma --rule-out detection_rule.txt
```
![Full triage run with the label summary](docs/demo/2_run.png)

The run assessed 200 entries with `qwen3-coder-next`: 116 BENIGN, 74 SUSPICIOUS and 10 MALICIOUS. The
results are in [`triage_results.csv`](triage_results.csv) and [`triage_results.json`](triage_results.json).

## 3. The generated detection rule
```
type detection_rule.txt
```
![Generated Sigma rule](docs/demo/3_rule.png)

The rule ([`detection_rule.txt`](detection_rule.txt)) flags SSH brute force against common service
accounts, sudo reads of `/etc/shadow`, and new accounts created with UID 0.

## 4. Unit tests
```
python -m pytest -v
```
![pytest: 9 passed](docs/demo/4_pytest.png)

## 5. Static analysis
```
semgrep scan --config auto logtriage.py
```
![Semgrep: 0 findings](docs/demo/5_semgrep.png)

## What the tool does
LogLens AI classifies every entry of a security log as benign, suspicious or malicious with a severity and
a reason, using a coding model that is told to treat the log text as untrusted data. From the risky
entries it writes a detection rule that can be reused to catch the same activity in future logs.

## Next steps
- A `--severity-min` option that reports only entries at or above a chosen severity.
- Validation of generated Sigma rules against the Sigma specification before they are saved.
- Packaging as an installable module with a `logtriage` console entry point.
