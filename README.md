# GRC Workbench

A small, self-hosted place to run a governance, risk and compliance program. It keeps your frameworks, controls, evidence, risks, findings, policies and vendors in one connected record, and it shows its reasoning.

![Overview of the demo workspace](docs/overview.png)

**[Try the online demo](https://grc-workbench.onrender.com)**. It uses made-up data, and each visitor gets a private copy. If nobody has used it for a while, it can take about a minute to wake up.

See the [walkthrough](docs/walkthrough.md) for one control going from a failed test to a closed finding.

## Start it

You need Python 3.12 or later.

| | Windows | Mac or Linux |
| --- | --- | --- |
| Look around with made-up data | double-click `start-demo.bat` | `./start.sh demo` |
| Start your own workspace | double-click `start.bat` | `./start.sh` |

Your browser opens at http://localhost:8765. The demo sign-in is `demo` with the password `demo-workbench`. The demo is rebuilt each time you start it, so don't keep real work there.

## What it does

- **Frameworks:** NIST CSF 2.0 (106 subcategories) and the NIST SP 800-53 Rev. 5 Moderate baseline (287 controls) are built in. You can import any other framework from a CSV.
- **Controls:** 35 starter controls, each mapped to one or both NIST frameworks. One control can support many requirements.
- **Evidence:** every uploaded file gets a SHA-256 fingerprint and an expiry date. If the file changes later, the app says so.
- **Automated checks:** upload an account list and the [Governance as Code](https://github.com/neviarrawlinson/governance-as-code) engine tests multifactor authentication or access reviews. The result becomes evidence, a test on the control and, if accounts fail, a finding.
- **Risks, findings, policies and vendors:** each has an owner and a review or due date. Overdue ones appear on the overview.
- **Activity log:** changes are chained together, so editing or removing an entry breaks the chain visibly.
- **Roles:** admin, contributor, and auditor, who can only view.

## Check your accounts

1. Export the user list from the system that holds your accounts.
2. In **Automated checks**, download the blank template and copy each account into it. You need `account_id`, `username`, `mfa_enabled` and `last_access_review_date`. One file works for both checks.
3. Choose **Try without saving** to see the result. Nothing is kept.
4. Mark the control as in place, then choose **Run and record**. The result becomes evidence and a test.

The made-up example shows every kind of result. Outside the demo, a file with example accounts can't be recorded as evidence.

The account list stays on your computer and isn't kept. The recorded result does list each account's ID, username and outcome.

## How it decides

- A control is **effective** only if it is in place, its latest test passed within the testing interval, and it has evidence that is still valid.
- A requirement is **supported** only if every applicable control mapped to it is effective.
- A finding on a control **can't be closed** until the control passes a retest.

These figures describe coverage. They don't decide whether you comply with a framework.

## Use it with Claude

Every record has a **Copy prompt** button that pairs it with the matching skill from the [governance skills library](https://github.com/neviarrawlinson/governance-systems-skills-library).

Claude can also read the workbench directly. Add this to the Claude desktop app's MCP configuration, with your own path:

```json
{
  "mcpServers": {
    "grc-workbench": {
      "command": "C:\\path\\to\\grc-workbench\\.venv\\Scripts\\python.exe",
      "args": ["-m", "workbench", "mcp", "--data", "C:\\path\\to\\grc-workbench\\data"],
      "env": { "PYTHONPATH": "C:\\path\\to\\grc-workbench" }
    }
  }
}
```

The connection is read-only. Whatever Claude reads is sent to Claude, so check that your data may be shared that way first.

## Other commands

Run these from this folder with `.venv\Scripts\python` on Windows or `.venv/bin/python` elsewhere.

| Command | What it does |
| --- | --- |
| `-m workbench public-demo` | Serves the demo to strangers: each visitor gets a private copy that is deleted later, and uploads and account changes are off |
| `-m workbench verify` | Checks the activity log and every evidence file |
| `-m workbench backup my-backup.zip` | Saves the database and evidence files |
| `-m workbench export my-folder` | Writes records as YAML, ready to keep in Git |
| `-m workbench reset-password USERNAME` | Sets a new password |

## Limits

- It is version 0.1 and is meant for one person or a small team on a trusted computer. It listens only on that computer unless you change `--host`.
- To share it on a network, put it behind HTTPS, set `WORKBENCH_HTTPS=1` and list its address in `WORKBENCH_HOSTS`. It has no single sign-on.
- The data folder is not encrypted by the app. Use disk encryption.
- Someone who can edit the database file could rebuild the whole activity log. Regular backups kept elsewhere protect against that.
- The starter controls and mappings were drafted by Claude. Their deadlines follow the public policy templates in grc-policy-library and enterprise-grc-library, and each mapping was read against NIST text. "Supported" means the linked controls are effective, not that every part of the requirement is met. A person should confirm both.
- ISO 27001, SOC 2 and PCI DSS text is copyrighted, so it is not included.

## Where it came from

Neviar Rawlinson directed this project, and Claude, Anthropic's AI model, wrote the code and drafted the starter content.

The idea of one connected, self-hosted record was inspired by [gigachad-grc](https://github.com/grcengineering/gigachad-grc). No code, text or data was copied from it, because its license doesn't allow a competing commercial product to be built on it.

NIST text comes from [NIST's OSCAL content](https://github.com/usnistgov/oscal-content) through `tools/build_frameworks.py`. The files in `workbench/engine` come from Governance as Code.

## License

GRC Workbench is released under the [MIT License](LICENSE). The fonts in `workbench/static/fonts` are under the SIL Open Font License, and their license files sit beside them. NIST's text isn't covered by this license.
