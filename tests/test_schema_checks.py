"""Proves that each check in schema_checks.py fails on a deliberately broken file.

These tests use small in-memory examples, so they do not depend on the detection files.
"""

import copy
import subprocess

import pytest

import schema_checks as sc

VALID = {
    "title": "Example detection",
    "id": "0123456789abcdef0123456789abcdef",
    "description": "Example.",
    "references": ["https://developer.okta.com/docs/"],
    "author": "Okta",
    "created_date": "2025-01-01",
    "modified_date": "2025-02-01",
    "threat": {
        "Tactic": ["Persistence"],
        "Technique": [{"T1078": "Valid Accounts"}],
    },
    "prevention": ["Enable Protected Actions."],
    "detection": {"okta_systemlog": {"OIE": 'eventType eq "system.api_token.create"'}},
    "false_positives": ["Approved automation."],
}


def broken(**changes):
    data = copy.deepcopy(VALID)
    data.update(changes)
    return data


def test_valid_example_passes_every_check(tmp_path):
    detections = tmp_path / "detections"
    detections.mkdir()
    path = str(detections / "example.yml")
    for name, check in sc.FILE_CHECKS.items():
        assert check(VALID, path) == [], name


@pytest.mark.parametrize(
    "value",
    [None, "", "ABCDEF0123456789ABCDEF0123456789", "0123456789abcdef0123456789abcde", "0123456789abcdef0123456789abcdefg", 123],
)
def test_id_format_fails(value):
    assert sc.check_id_format(broken(id=value))


@pytest.mark.parametrize(
    "changes",
    [
        {"created_date": "2025/01/01"},
        {"created_date": "2025-13-01"},
        {"modified_date": "2025-02-30"},
        {"modified_date": None},
        {"modified_date": "2024-12-31"},
        {"created_date": "2999-01-01", "modified_date": "2999-01-02"},
    ],
)
def test_dates_fail(changes):
    assert sc.check_dates(broken(**changes))


def test_unquoted_date_fails():
    # YAML turns an unquoted 2025-01-01 into a date object, not the required string
    import datetime

    assert sc.check_dates(broken(created_date=datetime.date(2025, 1, 1)))


@pytest.mark.parametrize(
    "threat",
    [
        None,
        {"Technique": [{"T1078": "Valid Accounts"}]},
        {"Tactic": [], "Technique": [{"T1078": "Valid Accounts"}]},
        {"Tactic": ["Persistance"], "Technique": [{"T1078": "Valid Accounts"}]},
        {"Tactic": ["Persistence"]},
        {"Tactic": ["Persistence"], "Technique": []},
        {"Tactic": ["Persistence"], "Technique": ["Valid Accounts"]},
        {"Tactic": ["Persistence"], "Technique": [{"T107": "Valid Accounts"}]},
        {"Tactic": ["Persistence"], "Technique": [{"T1078": "Account Manipulation"}]},
        {"Tactic": ["Persistence"], "Technique": [{"T9999": "Made Up"}]},
        {"Tactic": ["Persistence"], "Technique": [{"T1556.006": "Hybrid Identity"}]},
    ],
)
def test_threat_fails(threat):  # reported as a warning in CI, see WARNING_CHECKS
    assert sc.check_threat(broken(threat=threat))


@pytest.mark.parametrize(
    "technique",
    [
        {"T1078": "Valid Accounts"},
        "T1078: Valid Accounts",
        {"T1556.006": "Multi-Factor Authentication"},
        "T1556.006: Modify Authentication Process: Multi-Factor Authentication",
        {"T1556.006": "Modify Authentication Process.Multi-Factor Authentication"},
        {"T1556.006": "Modify Authentication Process - Multi-Factor Authentication"},
    ],
)
def test_threat_accepts_documented_forms(technique):
    data = broken(threat={"Tactic": ["Credential Access"], "Technique": [technique]})
    assert sc.check_threat(data) == []


@pytest.mark.parametrize("field", ["prevention", "false_positives"])
@pytest.mark.parametrize("value", [None, [], "A single string", [""], ["ok", None], [{"a": "b"}]])
def test_string_lists_fail(field, value):
    check = sc.FILE_CHECKS[field]
    assert check(broken(**{field: value}))


@pytest.mark.parametrize(
    "value",
    ["https://example.com", [None], ["Threat Research"], ["http://help.okta.com/"], [["https://a.com"]], ["https://ok.com", ""], []],
)
def test_references_fail(value):
    assert sc.check_references(broken(references=value))


def test_references_are_optional():
    data = broken()
    del data["references"]
    assert sc.check_references(data) == []


@pytest.mark.parametrize(
    "folder,name,title",
    [
        ("detections", "Mixed_Case.yml", "Example"),
        ("detections", "has-dash.yml", "Example"),
        ("detections", "example.yaml", "Example"),
        ("detections", "hunt_example.yml", "Example"),
        ("hunts", "example.yml", "Hunt on example"),
        ("hunts", "hunt_example.yml", "Example hunt"),
        ("hunts", "hunt_example.yml", None),
    ],
)
def test_file_name_fails(tmp_path, folder, name, title):
    (tmp_path / folder).mkdir()
    path = str(tmp_path / folder / name)
    assert sc.check_file_name(broken(title=title), path)


def test_hunt_file_name_passes(tmp_path):
    (tmp_path / "hunts").mkdir()
    path = str(tmp_path / "hunts" / "hunt_example.yml")
    assert sc.check_file_name(broken(title="Hunt on example"), path) == []


@pytest.mark.parametrize(
    "author",
    [None, "", "okta", "Datadog", ["Datadog"], ["Okta", "Okta"], ["Okta", "okta"], ["Okta", ""], [], ["Okta", None], ["Okta", "Datadog"], ["datadog", "Zeta", "Okta"]],
)
def test_author_fails(author):
    assert sc.check_author(broken(author=author))


@pytest.mark.parametrize("author", ["Okta", ["Okta"], ["Datadog", "Okta"], ["Alpha", "Datadog", "Okta"]])
def test_author_passes(author):
    assert sc.check_author(broken(author=author)) == []


# -------- comparison with the base branch ---------

def test_unreadable_base_file_fails_cleanly():
    assert sc.compare_with_base(None, VALID)


def test_new_tactic_names_are_accepted():
    for tactic in ("Stealth", "Defense Impairment", "Defense Evasion"):
        data = broken(threat={"Tactic": [tactic], "Technique": [{"T1078": "Valid Accounts"}]})
        assert sc.check_threat(data) == []


def test_changed_id_fails():
    assert sc.compare_with_base(VALID, broken(id="f" * 32, modified_date="2025-03-01"))


def test_unchanged_modified_date_fails():
    assert sc.compare_with_base(VALID, broken(description="Edited."))


def test_modified_date_going_backwards_fails():
    assert sc.compare_with_base(VALID, broken(modified_date="2025-01-15"))


def test_second_edit_on_the_same_day_passes():
    import datetime

    today = datetime.date.today().isoformat()
    assert sc.compare_with_base(broken(modified_date=today), broken(description="Edited again.", modified_date=today)) == []


def test_edit_with_new_modified_date_passes():
    assert sc.compare_with_base(VALID, broken(description="Edited.", modified_date="2025-03-01")) == []


# -------- git helpers, tested in a throwaway repository ---------

def git(cwd, *args):
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", *args],
        cwd=cwd, check=True, capture_output=True,
    )


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init", "-b", "master")
    (tmp_path / "detections").mkdir()
    for name in ("a.yml", "b.yml", "c.yml"):
        (tmp_path / "detections" / name).write_text(f"id: {name}\nmodified_date: '2025-01-01'\n" + "x: 1\n" * 10)
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-m", "base")
    git(tmp_path, "checkout", "-b", "feature")
    return tmp_path


def test_changed_files_reports_modified_and_renamed_but_not_added(repo):
    (repo / "detections" / "a.yml").write_text("id: a.yml\nmodified_date: '2025-02-02'\n" + "x: 1\n" * 10)
    git(repo, "mv", "detections/b.yml", "detections/b_new.yml")
    (repo / "detections" / "d.yml").write_text("id: d.yml\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-m", "change")
    base = sc.merge_base("master", cwd=str(repo))
    changed = sc.changed_files(base, cwd=str(repo))
    assert changed == [("detections/a.yml", "detections/a.yml")]


def test_changed_files_includes_uncommitted_edits_and_edited_renames(repo):
    git(repo, "mv", "detections/c.yml", "detections/c_new.yml")
    (repo / "detections" / "c_new.yml").write_text("id: c.yml\nmodified_date: '2025-04-04'\n" + "x: 1\n" * 10)
    base = sc.merge_base("master", cwd=str(repo))
    assert sc.changed_files(base, cwd=str(repo)) == [("detections/c.yml", "detections/c_new.yml")]
    assert sc.file_at_ref(base, "detections/c.yml", cwd=str(repo))["modified_date"] == "2025-01-01"


def test_base_ref_available(repo):
    assert sc.base_ref_available("master", cwd=str(repo))
    assert not sc.base_ref_available("origin/master", cwd=str(repo))


def test_threat_is_optional_and_only_warns():
    data = broken()
    del data["threat"]
    assert "threat" not in sc.FILE_CHECKS
    assert "threat" in sc.WARNING_CHECKS
    assert sc.check_threat(data)  # a missing mapping is reported


def test_merge_base_error_mentions_shallow_clone(repo):
    git(repo, "clone", "--depth", "1", f"file://{repo}", str(repo) + "_shallow")
    shallow = str(repo) + "_shallow"
    assert sc.is_shallow(cwd=shallow)
    with pytest.raises(RuntimeError, match="unshallow"):
        sc.merge_base("origin/nope", cwd=shallow)
