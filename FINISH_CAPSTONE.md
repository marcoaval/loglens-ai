# Finish the LogLens AI capstone

The application, instructor supplied tests, additional regression tests, requirements, MIT license, and CI workflow are ready for review. The original notebooks and Lab 6 outputs are preserved.

## Restore model access

Use the same Qwen account and endpoint as Labs 5 and 6. The older notebook's setup cell identifies the class server. If the saved API key is no longer available, recover or create it through the class server's normal account flow, or ask the instructor how to restore access. Do not send the key in chat or commit it to GitHub.

You can run the project in the Jupyter terminal or on your own computer. The README includes a hidden key prompt so the key does not appear in command history or on the screen.

## Run the application

Install `requirements.txt`, configure `QWEN_BASE_URL`, and enter the key privately as described in README.md. Try 25 entries first. Then run the full synthetic sample:

```bash
python logtriage.py --input examples/ssh_auth_sample.txt --output results.csv --json results.json --rule sigma --rule-out rule.txt
```

A successful run should show a connection, an entry count, label totals, and output paths. If every entry is UNKNOWN, resolve access or response errors before collecting the final evidence. Review `rule.txt`; model generated rules still need validation.

## Publish and verify

Use the existing public repository: https://github.com/marcoaval/loglens-ai

Review the changes before publishing. Include the new CLI, both test files, README.md, requirements.txt, DEMO.md, the sample dataset, and `.github/workflows/ci.yml`. Include the newly generated results and rule after the live run. Update `.gitignore` deliberately if those output names are ignored.

Open Actions and verify that both pytest and Semgrep finish successfully. A prepared workflow file alone is not evidence of a successful CI run. Add the demo recording link or screenshot series to DEMO.md once it exists.

## Fill the provided submission template

| Item | Required evidence |
| --- | --- |
| Screenshot 1 | CLI help and options |
| Screenshot 2 | Real model run and label summary |
| Screenshot 3 | Newly generated detection rule |
| Screenshot 4 | Passing pytest results |
| Screenshot 5 | Semgrep scan result |
| Screenshot 6 | Successful GitHub Actions run |
| Screenshot 7 | Public repository and rendered README |
| Screenshot 8 | Demo recording or demo screenshot series |

Use Marco Valenzuela as the student name. Include the repository URL and the actual demo link. Export the completed template as `MValenzuela_Lab7.pdf`. That PDF is the only file to submit to Canvas. Do not substitute offline fake responses for evidence of a real model run.
