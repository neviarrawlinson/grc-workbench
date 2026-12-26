# GRC Workbench: a walkthrough

GRC Workbench is a small web app for running a governance, risk and compliance program. It counts a control as effective only when a recent test and valid evidence prove it.

You can follow along in the [online demo](https://grc-workbench.onrender.com). It can take about a minute to wake up.

Everything shown here is sample data. Juniper Ridge Clinics, its people and its accounts are made up.

## One control, from failure to fix

### 1. See what needs attention

The overview lists the most pressing problems first. Here, 16 of 35 controls are proven effective, and the multifactor authentication control has failed its latest test.

![Overview listing the items that need attention, control health and open risks](walkthrough/overview.png)

### 2. Find out why

An automated check read a list of six accounts. Two had no multifactor authentication and no approved exception, so the app opened a finding with an owner and a due date.

![Finding FND-001 naming the two accounts that failed](walkthrough/finding.png)

### 3. Try to close it too early

The app refuses. A finding on a control stays open until the control passes a new test.

![Message saying the linked control needs a passing test first](walkthrough/refused.png)

### 4. Fix the accounts and test again

After multifactor authentication is turned on for both accounts, the check runs on the updated list. Five accounts pass. The sixth is a service account with an approved exception that hasn't expired.

![Retest result with five accounts passed and one approved exception](walkthrough/retest.png)

### 5. Close the finding

The control is now effective, and the page says why. The failed test stays in the history. Because this control maps to NIST SP 800-53, supported requirements rise from 50 to 53 of the 284 in scope.

![The control marked effective, with its evidence and closed finding](walkthrough/effective.png)

## The rules behind the numbers

- **Effective control:** it is in place, its latest test passed within the testing interval, and its evidence is still valid.
- **Supported requirement:** every applicable control mapped to it is effective. This measures coverage and doesn't decide compliance.
- **Evidence:** each uploaded file gets a SHA-256 fingerprint, so a later change shows.
- **Activity log:** each entry carries the fingerprint of the one before it, so an edited or removed entry breaks the chain.

The NIST Cybersecurity Framework 2.0 and the SP 800-53 Moderate baseline are built in, using NIST's own published text.

## How it was built

Neviar Rawlinson directed the project, and Claude, Anthropic's AI model, wrote the code.

- **Neviar** set the goal and approved the policy rules it follows: quarterly privileged access reviews, multifactor authentication for everyone, and no reuse of the last five passwords.
- **Claude** wrote the app and its tests, and drafted the 35 starter controls, their NIST mappings and this walkthrough.
- **Neviar's earlier public work** supplied the account checks, from [governance-as-code](https://github.com/neviarrawlinson/governance-as-code), and the deadlines in the controls, from [grc-policy-library](https://github.com/neviarrawlinson/grc-policy-library) and [enterprise-grc-library](https://github.com/neviarrawlinson/enterprise-grc-library).

The idea of one connected record came from [gigachad-grc](https://github.com/grcengineering/gigachad-grc). None of its code, text or data was copied.

The app uses Python, FastAPI and SQLite. Its 47 automated tests run on Windows and Linux after every change.

## What it doesn't do

- It is version 0.1, a portfolio project that hasn't been used to run a real program.
- Account lists are uploaded by hand. It has no live connections to other systems and no single sign-on.
- An expert hasn't reviewed the control mappings.
- Someone who can edit the database file could rebuild the whole activity log, so backups should be kept elsewhere.
