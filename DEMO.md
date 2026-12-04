# LogLens AI demo

LogLens AI classifies security log entries, saves structured results, and generates a detection rule from risky findings. Next I would add full Sigma schema validation and test model behavior against a larger set of prompt injection examples.

## Evidence status

The CLI and offline tests have been run locally. A new capstone run against the class Qwen server has not been completed. The repository's existing results and detection rule are from Lab 6, not a new CLI run. No demo recording or live model screenshots have been added yet.

## Walkthrough

Record a 2 to 3 minute video, or capture a short series of clearly labeled screenshots. Keep the API key out of the recording.

1. Show `python logtriage.py --help`.
2. After privately configuring the model endpoint and key, run:

   ```bash
   python logtriage.py --input examples/ssh_auth_sample.txt --output results.csv --json results.json --rule sigma --rule-out rule.txt
   ```

3. Show the label summary, `results.csv`, and `results.json`.
4. Open `rule.txt` and explain the activity the rule is intended to detect. Review the generated rule rather than assuming it is correct.
5. Run `python -m pytest -q` and show the passing results.
6. Run `semgrep scan --config auto --error logtriage.py` and show the scan result.
7. Show the successful GitHub Actions run and the public repository README.

## Demo link

Pending the live model run and recording or screenshot collection.
