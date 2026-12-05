# Demo

A walkthrough of LogLens AI running end to end: configuration, the command-line options, a full triage
run with a generated Sigma rule, the unit tests, and the Semgrep scan.

## Walkthrough
1. Install the dependencies and configure the model endpoint:
   ```
   pip install -r requirements.txt
   export QWEN_BASE_URL="http://your-server:8000/v1"
   export QWEN_API_KEY="your-api-key"
   ```
2. List the options:
   ```
   python logtriage.py --help
   ```
3. Assess a 200-line SSH authentication log and generate a Sigma rule:
   ```
   python logtriage.py --input ssh_auth_log.txt --output triage_results.csv --json triage_results.json --rule sigma --rule-out detection_rule.txt
   ```
   The tool prints the model it connected to, the number of entries per label, and a `Wrote` line for
   each output file.
4. Inspect the results in `triage_results.csv` and the rule in `detection_rule.txt`.
5. Run the offline unit tests:
   ```
   python -m pytest
   ```
6. Run the Semgrep static analysis scan:
   ```
   semgrep scan --config auto logtriage.py
   ```

## What the tool does
LogLens AI classifies every entry of a security log as benign, suspicious or malicious with a severity and
a reason, using a coding model that is told to treat the log text as untrusted data. From the risky
entries it writes a detection rule that can be reused to catch the same activity in future logs.

## Next steps
- A `--severity-min` option that reports only entries at or above a chosen severity.
- Validation of generated Sigma rules against the Sigma specification before they are saved.
- Packaging as an installable module with a `logtriage` console entry point.
