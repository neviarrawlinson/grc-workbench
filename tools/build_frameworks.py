"""Rebuild workbench/data/*.json from NIST's published OSCAL catalogs.

Usage: python tools/build_frameworks.py CSF_CATALOG.json SP800_53_MODERATE.json

Both source files come from https://github.com/usnistgov/oscal-content and are
works of the U.S. Government, so their text can be redistributed.
"""

import json
import re
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "workbench" / "data"
PARAM = re.compile(r"\{\{\s*insert:\s*param,\s*([^\s}]+)\s*\}\}")


def label(item):
    labels = [p for p in item.get("props", []) if p["name"] == "label"]
    plain = [p["value"] for p in labels if "class" not in p]
    return (plain or [p["value"] for p in labels] or [""])[0]


def fill(text, params, depth=0):
    """Replace parameter markers with a readable [placeholder]."""

    def swap(match):
        param = params.get(match.group(1), {})
        if "select" in param:
            choices = "; ".join(
                fill(c, params, depth + 1) if depth < 3 else c for c in param["select"].get("choice", [])
            )
            return f"[choose: {choices}]"
        return f"[{param.get('label', 'organization-defined value')}]"

    return re.sub(r"\s+", " ", PARAM.sub(swap, text)).strip()


def lines(part, params, depth=0):
    out = []
    if part.get("prose"):
        lead = label(part)
        out.append("  " * depth + (f"{lead} " if lead else "") + fill(part["prose"], params))
    for child in part.get("parts", []):
        if child["name"] == "item":
            out += lines(child, params, depth + (1 if part["name"] == "item" else 0))
    return out


def statement(control, params):
    for part in control.get("parts", []):
        if part["name"] == "statement":
            return "\n".join(lines(part, params))
    return ""


def csf(catalog):
    rows = []
    for function in catalog["groups"]:
        for category in function["controls"]:
            for sub in category.get("controls", []):
                if any(p["name"] == "status" and p["value"] == "withdrawn" for p in sub.get("props", [])):
                    continue
                text = statement(sub, {})
                if text:
                    rows.append(
                        {
                            "ref": sub["id"],
                            "group": f"{function['title'].title()}: {category['title']}",
                            "title": text,
                            "text": "",
                        }
                    )
    return rows


def sp80053(catalog):
    rows = []
    for family in catalog["groups"]:
        params = {}

        def collect(control):
            for param in control.get("params", []):
                params[param["id"]] = param
            for child in control.get("controls", []):
                collect(child)

        def emit(control):
            rows.append(
                {
                    "ref": label(control),
                    "group": family["title"],
                    "title": control["title"],
                    "text": statement(control, params),
                }
            )
            for child in control.get("controls", []):
                emit(child)

        for control in family["controls"]:
            collect(control)
        for control in family["controls"]:
            emit(control)
    return rows


def write(name, meta, rows):
    refs = [row["ref"] for row in rows]
    assert len(refs) == len(set(refs)), "duplicate refs"
    payload = {**meta, "requirements": rows}
    (OUT / name).write_text(json.dumps(payload, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(name, len(rows))


if __name__ == "__main__":
    first, second = (json.loads(Path(p).read_text(encoding="utf-8"))["catalog"] for p in sys.argv[1:3])
    source = "NIST OSCAL content, github.com/usnistgov/oscal-content"
    write("nist-csf-2.0.json", {"key": "nist-csf", "name": "NIST Cybersecurity Framework", "version": "2.0", "source": source}, csf(first))
    write("nist-800-53-moderate.json", {"key": "nist-800-53-moderate", "name": "NIST SP 800-53 Moderate baseline", "version": second["metadata"]["version"], "source": source}, sp80053(second))
