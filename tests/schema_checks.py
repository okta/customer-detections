"""Schema and metadata checks for detection and hunt files.

Each check takes the parsed YAML (and sometimes the file path) and returns a list of
problems. An empty list means the check passed. The checks are plain functions so that
tests/test_schema_checks.py can prove that each one fails on a deliberately broken file.
"""

import datetime
import os
import re
import subprocess

import yaml

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(TESTS_DIR, ".."))
MITRE_FILE = os.path.join(TESTS_DIR, "mitre_attack.yml")
KNOWN_ISSUES_FILE = os.path.join(TESTS_DIR, "known_issues.yml")

ID_RE = re.compile(r"^[0-9a-f]{32}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TECHNIQUE_RE = re.compile(r"^(T\d{4}(?:\.\d{3})?): (\S.*)$")
FILE_NAME_RE = re.compile(r"^[a-z0-9_]+\.yml$")


def load_mitre():
    with open(MITRE_FILE, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def load_known_issues():
    with open(KNOWN_ISSUES_FILE, "r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


# -------- id ---------

def check_id_format(data, path=None):
    value = data.get("id")
    if not isinstance(value, str) or not ID_RE.match(value):
        return [f"id must be 32 lowercase hex characters, got {value!r}"]
    return []


# -------- dates ---------

def _parse_date(value):
    """Return a date for a quoted 'YYYY-MM-DD' string, or None."""
    if not isinstance(value, str) or not DATE_RE.match(value):
        return None
    try:
        return datetime.date.fromisoformat(value)
    except ValueError:
        return None


def check_dates(data, path=None):
    problems = []
    parsed = {}
    for field in ("created_date", "modified_date"):
        value = data.get(field)
        parsed[field] = _parse_date(value)
        if parsed[field] is None:
            problems.append(
                f"{field} must be a quoted 'YYYY-MM-DD' string with a real calendar date, got {value!r}"
            )
    created, modified = parsed["created_date"], parsed["modified_date"]
    # one day of slack for time zones
    latest = datetime.date.today() + datetime.timedelta(days=1)
    for field, value in (("created_date", created), ("modified_date", modified)):
        if value and value > latest:
            problems.append(f"{field} {data[field]} is in the future")
    if created and modified and modified < created:
        problems.append(
            f"modified_date {data['modified_date']} is before created_date {data['created_date']}"
        )
    return problems


# -------- threat ---------

def _technique_text(entry):
    """Return the technique as 'Txxxx: Name'.

    YAML reads an unquoted `- T1078: Valid Accounts` as a one-key mapping, and a quoted
    one as a string, so both are accepted here.
    """
    if isinstance(entry, dict) and len(entry) == 1:
        key, value = next(iter(entry.items()))
        return f"{key}: {value}"
    return entry


def _normalize_name(name):
    """Treat ':', '.' and ' - ' between a parent technique and a sub-technique as the same."""
    name = re.sub(r"\s*(?:\.|\s-\s|:)\s*", ": ", name.strip())
    return name.lower()


def _expected_names(technique_id, mitre):
    """Accepted names for an id: the name alone, or 'Parent: Sub-technique' for sub-techniques."""
    names = mitre["techniques"]
    own = names[technique_id]
    accepted = {_normalize_name(own)}
    if "." in technique_id:
        parent = names.get(technique_id.split(".")[0])
        if parent:
            accepted.add(_normalize_name(f"{parent}: {own}"))
    return accepted


def check_threat(data, path=None, mitre=None):
    mitre = mitre or load_mitre()
    threat = data.get("threat")
    if threat is None:
        return ["threat is missing; add the MITRE ATT&CK tactic and technique if one applies"]
    if not isinstance(threat, dict):
        return [f"threat must be a mapping with Tactic and Technique lists, got {type(threat).__name__}"]

    problems = []
    tactics = threat.get("Tactic")
    if not isinstance(tactics, list) or not tactics:
        problems.append("threat.Tactic must be a non-empty list")
    else:
        for tactic in tactics:
            if tactic not in mitre["tactics"]:
                problems.append(f"threat.Tactic {tactic!r} is not a MITRE ATT&CK tactic name")

    techniques = threat.get("Technique")
    if not isinstance(techniques, list) or not techniques:
        problems.append("threat.Technique must be a non-empty list")
        return problems

    for entry in techniques:
        text = _technique_text(entry)
        match = TECHNIQUE_RE.match(text) if isinstance(text, str) else None
        if not match:
            problems.append(f"threat.Technique {entry!r} must use the form 'Txxxx: Name' or 'Txxxx.xxx: Name'")
            continue
        technique_id, name = match.groups()
        if technique_id not in mitre["techniques"]:
            problems.append(
                f"threat.Technique {technique_id} is not in tests/mitre_attack.yml; "
                "check the id and name at https://attack.mitre.org and add it there"
            )
        elif _normalize_name(name) not in _expected_names(technique_id, mitre):
            problems.append(
                f"threat.Technique {technique_id} is named {name!r} but MITRE ATT&CK calls it "
                f"{mitre['techniques'][technique_id]!r}"
            )
    return problems


# -------- prevention, false_positives, references ---------

def _check_string_list(data, field):
    value = data.get(field)
    if not isinstance(value, list) or not value:
        return [f"{field} must be a non-empty list"]
    if not all(isinstance(item, str) and item.strip() for item in value):
        return [f"{field} must contain only non-empty strings"]
    return []


def check_prevention(data, path=None):
    return _check_string_list(data, "prevention")


def check_false_positives(data, path=None):
    return _check_string_list(data, "false_positives")


def check_references(data, path=None):
    """references is optional, but every entry that is present must be an https link."""
    if "references" not in data:
        return []
    value = data["references"]
    if not isinstance(value, list):
        return [f"references must be a list of https links, got {type(value).__name__}"]
    if not value:
        return ["references is an empty list; add a link or remove the key"]
    problems = []
    for entry in value:
        if not isinstance(entry, str) or not re.match(r"^https://\S+$", entry):
            problems.append(f"references entry {entry!r} must be an https link")
    return problems


# -------- file name, title, author ---------

def check_file_name(data, path):
    name = os.path.basename(path)
    parent = os.path.basename(os.path.dirname(os.path.abspath(path)))
    problems = []
    if not FILE_NAME_RE.match(name):
        problems.append(f"file name {name!r} must use only lowercase letters, digits and underscores, with a .yml extension")
    if parent == "hunts":
        if not name.startswith("hunt_"):
            problems.append(f"hunt file name {name!r} must start with 'hunt_'")
        title = data.get("title")
        if not isinstance(title, str) or not title.startswith("Hunt on "):
            problems.append(f"hunt title {title!r} must start with 'Hunt on '")
    elif parent == "detections" and name.startswith("hunt_"):
        problems.append(f"detection file name {name!r} must not start with 'hunt_'; hunts go in hunts/")
    return problems


def check_author(data, path=None):
    author = data.get("author")
    if author == "Okta":
        return []
    if isinstance(author, list) and author:
        if not all(isinstance(a, str) and a.strip() for a in author):
            return ["author list must contain only non-empty strings"]
        if len({a.lower() for a in author}) != len(author):
            return [f"author list has duplicates: {author!r}"]
        if "Okta" not in author:
            return [f"author list must include 'Okta', got {author!r}"]
        if author != sorted(author, key=str.lower):
            return [f"author list must be in alphabetical order, got {author!r}"]
        return []
    return [f"author must be 'Okta' (or a list that includes 'Okta' for a collaboration), got {author!r}"]


# Per-file checks, run on every detection and hunt. The key is the name used in
# tests/known_issues.yml.
FILE_CHECKS = {
    "id_format": check_id_format,
    "dates": check_dates,
    "prevention": check_prevention,
    "false_positives": check_false_positives,
    "references": check_references,
    "file_name": check_file_name,
    "author": check_author,
}


# Optional metadata, reported as a warning instead of a failure. The MITRE mapping is optional,
# but when it is missing or invalid the test run says so.
WARNING_CHECKS = {
    "threat": check_threat,
}


# -------- comparison with the base branch ---------

def compare_with_base(old, new):
    """Checks for a file that already existed on the base branch and has changed."""
    if not isinstance(old, dict) or not isinstance(new, dict):
        return ["file could not be read as a YAML mapping on one side of the comparison"]
    problems = []
    if new.get("id") != old.get("id"):
        problems.append(
            f"id changed from {old.get('id')!r} to {new.get('id')!r}; an id never changes after merge"
        )
    old_modified = _parse_date(old.get("modified_date"))
    new_modified = _parse_date(new.get("modified_date"))
    today = {datetime.date.today().isoformat(), datetime.datetime.now(datetime.timezone.utc).date().isoformat()}
    if new.get("modified_date") == old.get("modified_date") and new.get("modified_date") not in today:
        # Equal is fine when the base already carries today's date (a second edit on the same day)
        problems.append(
            f"file changed but modified_date is still {new.get('modified_date')!r}; set it to the date of the change"
        )
    elif old_modified and new_modified and new_modified < old_modified:
        problems.append(
            f"modified_date went backwards from {old.get('modified_date')} to {new.get('modified_date')}"
        )
    return problems


def _git(*args, cwd=REPO_ROOT):
    return subprocess.run(
        ["git", *args], cwd=cwd, capture_output=True, text=True, check=False
    )


def base_ref_available(base_ref, cwd=REPO_ROOT):
    return _git("rev-parse", "--verify", "--quiet", f"{base_ref}^{{commit}}", cwd=cwd).returncode == 0


def is_shallow(cwd=REPO_ROOT):
    return _git("rev-parse", "--is-shallow-repository", cwd=cwd).stdout.strip() == "true"


def merge_base(base_ref, cwd=REPO_ROOT):
    result = _git("merge-base", base_ref, "HEAD", cwd=cwd)
    if result.returncode != 0:
        hint = " The clone is shallow; run 'git fetch --unshallow'." if is_shallow(cwd) else ""
        raise RuntimeError(f"git merge-base {base_ref} HEAD failed: {result.stderr.strip()}.{hint}")
    return result.stdout.strip()


def changed_files(base_commit, cwd=REPO_ROOT):
    """Files changed since base_commit, including uncommitted changes.

    Returns a list of (old_path, new_path) for modified files and for renamed files whose
    content changed. Added files and pure renames are left out.
    """
    diff = _git("diff", "--name-status", "-M", base_commit, cwd=cwd)
    if diff.returncode != 0:
        raise RuntimeError(f"git diff failed: {diff.stderr.strip()}")
    results = []
    for line in diff.stdout.splitlines():
        parts = line.split("\t")
        status = parts[0]
        if status == "M":
            results.append((parts[1], parts[1]))
        elif status.startswith("R") and status != "R100":
            results.append((parts[1], parts[2]))
    return results


def file_at_ref(ref, path, cwd=REPO_ROOT):
    result = _git("show", f"{ref}:{path}", cwd=cwd)
    if result.returncode != 0:
        raise RuntimeError(f"git show {ref}:{path} failed: {result.stderr.strip()}")
    return yaml.safe_load(result.stdout)
