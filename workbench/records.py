"""What each kind of record holds. Lists, forms and exports are built from this."""

from datetime import date, timedelta

LEVEL_OPTIONS = [("low", "Low"), ("medium", "Medium"), ("high", "High"), ("critical", "Critical")]
LIKELIHOOD = [(1, "1 Rare"), (2, "2 Unlikely"), (3, "3 Possible"), (4, "4 Likely"), (5, "5 Almost certain")]
IMPACT = [(1, "1 Minor"), (2, "2 Limited"), (3, "3 Moderate"), (4, "4 Major"), (5, "5 Severe")]


def F(name, label, kind="text", **extra):
    return {"name": name, "label": label, "kind": kind, "required": False, "help": "", "options": [], **extra}


KINDS = {
    "controls": {
        "one": "control", "many": "Controls", "skill": "control-testing-workpaper",
        "intro": "What you do to meet requirements and reduce risk.",
        "fields": [
            F("ref", "Reference", required=True, help="For example IAM-05"),
            F("title", "Title", required=True),
            F("description", "What the control does", "area", required=True),
            F("category", "Category"),
            F("owner", "Owner"),
            F("status", "Status", "select", options=[("not_started", "Not started"), ("in_progress", "Being put in place"), ("in_place", "In place"), ("not_applicable", "Not applicable")]),
            F("status_reason", "Reason, if not applicable", "area", help="Auditors will ask for this."),
            F("test_every_days", "Test every (days)", "number", required=True, default=90, min=1, max=1095),
            F("engine_check", "Automated check", "select", options=[("", "None"), ("mfa_enabled", "Multifactor authentication is on"), ("access_review_current", "Access reviews are up to date")]),
        ],
    },
    "evidence": {
        "one": "evidence", "many": "Evidence", "skill": "control-evidence-quality-check",
        "intro": "Proof that controls work. Uploaded files are fingerprinted so later changes show up.",
        "links": "evidence_controls", "own": "evidence_id",
        "fields": [
            F("title", "Title", required=True),
            F("description", "What it shows", "area"),
            F("collected_on", "Collected on", "date", required=True, default=0),
            F("valid_until", "Valid until", "date", required=True, default=90),
        ],
    },
    "risks": {
        "one": "risk", "many": "Risks", "skill": "risk-register-builder",
        "intro": "What could go wrong, how bad it would be and what you decided to do.",
        "links": "risk_controls", "own": "risk_id",
        "fields": [
            F("title", "Title", required=True),
            F("description", "Cause, event and consequence", "area", required=True),
            F("category", "Category"),
            F("owner", "Owner", required=True),
            F("likelihood", "Likelihood before controls", "select", options=LIKELIHOOD, default=3),
            F("impact", "Impact before controls", "select", options=IMPACT, default=3),
            F("residual_likelihood", "Likelihood now", "select", options=LIKELIHOOD, default=3),
            F("residual_impact", "Impact now", "select", options=IMPACT, default=3),
            F("treatment", "Decision", "select", options=[("mitigate", "Mitigate"), ("accept", "Accept"), ("transfer", "Transfer"), ("avoid", "Avoid")]),
            F("treatment_plan", "Plan or reason for the decision", "area"),
            F("status", "Status", "select", options=[("open", "Open"), ("closed", "Closed")]),
            F("review_on", "Next review", "date", required=True, default=90),
        ],
    },
    "findings": {
        "one": "finding", "many": "Findings", "skill": "audit-finding-remediation",
        "intro": "Problems to fix, each with an owner and a due date.",
        "fields": [
            F("title", "Title", required=True),
            F("description", "What was found", "area", required=True),
            F("severity", "Severity", "select", options=LEVEL_OPTIONS, default="medium"),
            F("owner", "Owner", required=True),
            F("control_id", "Control", "control"),
            F("opened_on", "Opened on", "date", required=True, default=0),
            F("due_on", "Due", "date", required=True, default=60),
            F("status", "Status", "select", options=[("open", "Open"), ("in_progress", "Being fixed"), ("closed", "Closed")]),
            F("closure_note", "How it was fixed", "area", help="Needed to close. A linked control must also pass a retest."),
        ],
    },
    "policies": {
        "one": "policy", "many": "Policies", "skill": "policy-writing-review",
        "intro": "The rules your controls carry out.",
        "links": "policy_controls", "own": "policy_id",
        "fields": [
            F("title", "Title", required=True),
            F("description", "Summary", "area"),
            F("owner", "Owner", required=True),
            F("version", "Version", required=True, default="1.0"),
            F("status", "Status", "select", options=[("draft", "Draft"), ("approved", "Approved"), ("retired", "Retired")]),
            F("approved_by", "Approved by"),
            F("approved_on", "Approved on", "date"),
            F("review_on", "Next review", "date", required=True, default=365),
            F("body", "Policy text", "long"),
        ],
    },
    "vendors": {
        "one": "vendor", "many": "Vendors", "skill": "third-party-risk-review",
        "intro": "Suppliers you depend on and how closely you watch them.",
        "fields": [
            F("title", "Name", required=True),
            F("description", "What they provide", "area", required=True),
            F("tier", "Criticality", "select", options=LEVEL_OPTIONS, default="medium"),
            F("data_shared", "Data shared with them"),
            F("owner", "Relationship owner", required=True),
            F("status", "Status", "select", options=[("in_review", "In review"), ("approved", "Approved"), ("conditional", "Approved with conditions"), ("ended", "Ended")]),
            F("last_review", "Last review", "date"),
            F("review_on", "Next review", "date", required=True, default=365),
            F("notes", "Review notes", "area"),
        ],
    },
}


def option_label(kind: str, field: str, value) -> str:
    for spec in KINDS[kind]["fields"]:
        if spec["name"] == field:
            return next((label for key, label in spec["options"] if str(key) == str(value)), str(value))
    return str(value)


def blank(kind: str) -> dict:
    values = {}
    for spec in KINDS[kind]["fields"]:
        default = spec.get("default", spec["options"][0][0] if spec["options"] else "")
        if spec["kind"] == "date":
            default = (date.today() + timedelta(days=default)).isoformat() if isinstance(default, int) else ""
        values[spec["name"]] = default
    return values


def clean(kind: str, form) -> tuple[dict, list[str]]:
    """Read a submitted form into typed values, collecting every problem."""
    values, problems = {}, []
    for spec in KINDS[kind]["fields"]:
        raw = str(form.get(spec["name"], "")).replace("\r\n", "\n").strip()
        value: object = raw
        if spec["required"] and not raw:
            problems.append(f"{spec['label']} is required.")
        elif spec["kind"] == "date" and raw:
            try:
                value = date.fromisoformat(raw).isoformat()
            except ValueError:
                problems.append(f"{spec['label']} is not a valid date.")
        elif spec["kind"] == "number" and raw:
            if raw.isascii() and raw.isdigit() and spec["min"] <= int(raw) <= spec["max"]:
                value = int(raw)
            else:
                problems.append(f"{spec['label']} must be a whole number from {spec['min']} to {spec['max']}.")
        elif spec["kind"] == "select":
            match = [key for key, _ in spec["options"] if str(key) == raw]
            if match:
                value = match[0]
            else:
                problems.append(f"Choose a value for {spec['label'].lower()}.")
        elif spec["kind"] == "control":
            value = int(raw) if raw.isascii() and raw.isdigit() else None
        values[spec["name"]] = value
    return values, problems
