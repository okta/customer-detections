import os
import warnings
import yaml
import pytest
import yamllint.config
import yamllint.linter
from glob import glob

import schema_checks

BASE_DIR = os.path.dirname(__file__)
RULE_DIRS = [
    os.path.join(BASE_DIR, "..", "detections"),
    os.path.join(BASE_DIR, "..", "hunts"),
]


def list_yaml_files():
    yaml_files = []
    for rule_dir in RULE_DIRS:
        clean_dir = os.path.abspath(rule_dir)
        
        if not os.path.exists(clean_dir):
            print(f"WARNING: Directory not found: {clean_dir}")
            continue

        found = glob(os.path.join(clean_dir, "*.yml")) + \
                glob(os.path.join(clean_dir, "*.yaml"))
                
        yaml_files.extend([os.path.abspath(f) for f in found])

    return sorted(yaml_files)


def load_yaml_file(path):
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


# -------- YAML PARSING TEST ---------

@pytest.mark.parametrize("yaml_file", list_yaml_files())
def test_yaml_parses(yaml_file):
    #Ensure YAML parses correctly
    try:
        data = load_yaml_file(yaml_file)
        assert isinstance(data, dict), f"YAML must be a dict in {yaml_file}"
    except Exception as e:
        pytest.fail(f"Failed to parse {yaml_file}: {e}")


# -------- REQUIRED FIELD VALIDATION ---------

REQUIRED_FIELDS = [
    "title",
    "id",
    "description",
    "author",
    "created_date",
    "modified_date",
    "prevention",
    "detection",
    "false_positives",
]

@pytest.mark.parametrize("yaml_file", list_yaml_files())
def test_required_fields(yaml_file):
    data = load_yaml_file(yaml_file)
    missing = [field for field in REQUIRED_FIELDS if field not in data]

    if missing:
        pytest.fail(
            f"Missing required fields in {yaml_file}: {', '.join(missing)}"
        )


# -------- UNIQUE ID VALIDATION ---------

def test_unique_ids():
    #Ensures theres no duplicate hashes
    seen_ids = {}
    for yaml_file in list_yaml_files():
        data = load_yaml_file(yaml_file)
        rule_id = data.get("id")

        if rule_id in seen_ids:
            pytest.fail(
                f"Duplicate ID '{rule_id}' found in:\n"
                f" - {seen_ids[rule_id]}\n"
                f" - {yaml_file}"
            )

        seen_ids[rule_id] = yaml_file


# -------- DETECTION BLOCK VALIDATION ---------

@pytest.mark.parametrize("yaml_file", list_yaml_files())
def test_detection_block(yaml_file):
    data = load_yaml_file(yaml_file)
    detection = data.get("detection")

    assert isinstance(detection, dict), f"detection must be a dict in {yaml_file}"
    assert len(detection) >= 1, f"No detection queries found in {yaml_file}"


# -------- YAMLLINT VALIDATION ---------

@pytest.mark.parametrize("yaml_file", list_yaml_files())
def test_yamllint_compliance(yaml_file):
    #Run yamllint on files
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    config_path = os.path.join(repo_root, ".yamllint")
    
    if not os.path.exists(config_path):
        pytest.fail(f"Config not found at: {config_path}")

    print(f"DEBUG: Using config from {config_path}")
    conf = yamllint.config.YamlLintConfig(file=config_path)

    with open(yaml_file, "r", encoding="utf-8") as f:
        content = f.read()

    problems = list(yamllint.linter.run(content, conf, yaml_file))

    if problems:
        error_msg = f"Yamllint violations in {os.path.basename(yaml_file)}:\n"
        for p in problems:
            error_msg += (
                f"  Line {p.line}: [{p.level.upper()}] {p.message} ({p.rule})\n"
            )
        pytest.fail(error_msg)


# -------- SCHEMA AND METADATA CHECKS ---------
# The checks live in tests/schema_checks.py. Files that already break a check are listed in
# tests/known_issues.yml so the check can run on every new and changed file now; remove the
# entry when the file is fixed (the test fails if an entry is no longer needed).

REPO_ROOT = os.path.abspath(os.path.join(BASE_DIR, ".."))
KNOWN_ISSUES = schema_checks.load_known_issues()
BASE_REF = os.environ.get("DETECTIONS_BASE_REF", "origin/master")


def repo_path(yaml_file):
    return os.path.relpath(yaml_file, REPO_ROOT).replace(os.sep, "/")


CHECK_CASES = [
    pytest.param(check_name, yaml_file, id=f"{check_name}-{repo_path(yaml_file)}")
    for check_name in schema_checks.FILE_CHECKS
    for yaml_file in list_yaml_files()
]


@pytest.mark.parametrize("check_name,yaml_file", CHECK_CASES)
def test_schema_and_metadata(check_name, yaml_file):
    data = load_yaml_file(yaml_file)
    problems = schema_checks.FILE_CHECKS[check_name](data, yaml_file)
    listed = repo_path(yaml_file) in (KNOWN_ISSUES.get(check_name) or [])

    if listed and not problems:
        pytest.fail(
            f"{repo_path(yaml_file)} now passes the '{check_name}' check; "
            f"remove it from tests/known_issues.yml"
        )
    if listed:
        pytest.skip(f"known issue: {'; '.join(problems)}")
    if problems:
        pytest.fail(
            f"{check_name} check failed in {repo_path(yaml_file)}:\n  - " + "\n  - ".join(problems)
        )


WARNING_CASES = [
    pytest.param(check_name, yaml_file, id=f"{check_name}-{repo_path(yaml_file)}")
    for check_name in schema_checks.WARNING_CHECKS
    for yaml_file in list_yaml_files()
]


@pytest.mark.parametrize("check_name,yaml_file", WARNING_CASES)
def test_optional_metadata_warns(check_name, yaml_file):
    """The MITRE mapping is optional: a missing or invalid one is a warning, not a failure."""
    data = load_yaml_file(yaml_file)
    for problem in schema_checks.WARNING_CHECKS[check_name](data, yaml_file):
        warnings.warn(f"{repo_path(yaml_file)}: {problem}", UserWarning, stacklevel=1)


def test_known_issues_point_to_existing_files():
    existing = {repo_path(f) for f in list_yaml_files()}
    checks = set(schema_checks.FILE_CHECKS)  # warnings are not listed here
    for check_name, files in KNOWN_ISSUES.items():
        assert check_name in checks, f"tests/known_issues.yml has an unknown check '{check_name}'"
        for listed in files or []:
            assert listed in existing, (
                f"tests/known_issues.yml lists {listed} under '{check_name}' but the file does not exist"
            )


# -------- COMPARISON WITH THE BASE BRANCH ---------

def changed_rule_files():
    """Modified detection and hunt files as (old_path, new_path), compared with BASE_REF.

    Skips when the base branch is not available locally. In CI (CI=true) a missing base
    branch fails instead, so the check cannot be skipped silently.
    """
    if not schema_checks.base_ref_available(BASE_REF):
        if os.environ.get("CI"):
            pytest.fail(
                f"Base ref {BASE_REF} not found. Fetch it first: "
                f"git fetch origin master:refs/remotes/origin/master"
            )
        pytest.skip(f"Base ref {BASE_REF} not found; run 'git fetch origin master' to enable this check")
    try:
        base_commit = schema_checks.merge_base(BASE_REF)
    except RuntimeError as error:
        if os.environ.get("CI"):
            pytest.fail(str(error))
        pytest.skip(str(error))
    rule_prefixes = ("detections/", "hunts/")
    changed = [
        (old, new)
        for old, new in schema_checks.changed_files(base_commit)
        if new.startswith(rule_prefixes) and new.endswith((".yml", ".yaml"))
    ]
    return base_commit, changed


def test_id_and_modified_date_on_changed_files():
    """An id never changes after merge, and a changed file gets a new modified_date."""
    base_commit, changed = changed_rule_files()
    failures = []
    for old_path, new_path in changed:
        old = schema_checks.file_at_ref(base_commit, old_path)
        with open(os.path.join(REPO_ROOT, new_path), "r", encoding="utf-8") as f:
            new = yaml.safe_load(f)
        for problem in schema_checks.compare_with_base(old, new):
            failures.append(f"{new_path}: {problem}")
    if failures:
        pytest.fail("\n".join(failures))
