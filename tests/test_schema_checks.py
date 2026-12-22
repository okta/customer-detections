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


# -------- System Log filter, Datadog variant, explanation ---------

def with_filter(text, **extra):
    data = copy.deepcopy(VALID)
    data["detection"] = {"okta_systemlog": {"OIE": text, **extra}}
    return data


def test_event_types_file_is_the_okta_catalog_snapshot():
    known = sc.load_event_types()
    assert len(known) > 1000
    assert {"user.session.start", "user.account.privilege.revoke", "system.api_token.create"} <= known
    assert not any(name.startswith("#") or " " in name for name in known)


@pytest.mark.parametrize(
    "text",
    [
        'eventType eq "user.session.start"',
        'eventType eq "user.session.start" and outcome.result eq "FAILURE"',
        'eventType EQ "user.session.start" AND outcome.result eq "FAILURE"',
        'eventType sw "user.account.privilege" and not (actor.alternateId eq "a@example.com" or actor.alternateId eq "b@example.com")',
        'eventType co "user.authentication" and debugContext.debugData.behaviors co "New Device=POSITIVE"',
        'transaction.detail.requestApiTokenId pr and (outcome.result eq "SUCCESS" or outcome.result eq "ALLOW")',
        'eventType eq "user.session.start" and displayMessage eq "has a # inside quotes"',
        'eventType eq "user.session.start" and displayMessage eq "say \\"hi\\""',
        'client.geographicalContext.city eq "Paris" and published gt "2025-01-01T00:00:00Z"',
        'eventType eq "user.session.start" and securityContext.isProxy eq true and transaction.detail.count gt 5',
    ],
)
def test_system_log_filter_accepts_valid_filters(text):
    assert sc.check_system_log_filter(with_filter(text)) == []


@pytest.mark.parametrize(
    "text, fragment",
    [
        ('eventType eq "user.session.start" and (outcome.result eq "SUCCESS"', "missing )"),
        ('eventType eq "user.session.start") and outcome.result eq "SUCCESS"', "extra )"),
        ('eventType eq "user.session.start"\n# only successes\nand outcome.result eq "SUCCESS"', "inline #"),
        ('eventType eq "user.session.start" and outcome.result eq "SUCCESS"  # note', "inline #"),
        ('eventType eq "user.session.start and outcome.result eq "SUCCESS"', None),
        ('eventType eq "user.session.start', "unterminated quote"),
        ('eventType "user.session.start"', "is not an operator"),
        ('eventType eqq "user.session.start"', "is not an operator"),
        ('eventType eq', "no value"),
        ('eventType eq and outcome.result eq "SUCCESS"', "no value"),
        ('eventType eq "user.session.start" and', "expected"),
        ('eventType eq ["user.session.start"]', "has no lists"),
        ('eventType eq user.session.start', "must be in double quotes"),
        ('actor.alternateId eq a@example.com', "must be in double quotes"),
        ('eventType eq "user.session.start" outcome.result eq "SUCCESS"', "expected and, or"),
        ('and eventType eq "user.session.start"', "expected a field name"),
        ('eventType in ["system.api_token.create", "system.api_token.update"]', "has no lists"),
        ('eventType eq "user.session.start", outcome.result eq "SUCCESS"', "has no lists"),
        ("", "non-empty"),
        ("   \n", "non-empty"),
    ],
)
def test_system_log_filter_fails_on_syntax_errors(text, fragment):
    problems = sc.check_system_log_filter(with_filter(text))
    assert problems
    if fragment:
        assert fragment in problems[0]


def test_system_log_filter_must_be_a_string():
    assert sc.check_system_log_filter(with_filter(["eventType eq x"]))


@pytest.mark.parametrize(
    "text",
    [
        'eventType eq "user.account.priviledge.revoke"',
        'eventType eq "user.account.privilege"',
        'eventType ne "user.session.stat"',
        'eventType sw "user.account.privileges"',
        'eventType co "authenticaton"',
        'eventType ew "tokenn"',
        'eventType eq "user.account.privilege.*"',
        'eventType eq "User.Session.Start"',
        'outcome.result eq "SUCCESS" and eventType eq "system.api_token.creat"',
    ],
)
def test_system_log_filter_fails_on_unknown_event_types(text):
    problems = sc.check_system_log_filter(with_filter(text))
    assert problems and "event type" in problems[0]


def test_unknown_event_type_message_says_how_to_fix_it():
    message = sc.check_system_log_filter(with_filter('eventType eq "user.session.starts"'))[0]
    assert "tests/okta_event_types.txt" in message


def test_event_types_can_be_overridden_for_a_new_type():
    data = with_filter('eventType eq "brand.new.event"')
    assert sc.check_system_log_filter(data)
    assert sc.check_system_log_filter(data, event_types={"brand.new.event"}) == []


@pytest.mark.parametrize("field", ["debugContext.debugData.url", "debugContext.debugData.requestUri"])
def test_system_log_filter_fails_on_contains_for_unsupported_fields(field):
    problems = sc.check_system_log_filter(with_filter(f'eventType eq "user.session.start" and {field} co "/api"'))
    assert problems and "does not support the co operator" in problems[0]
    assert sc.check_system_log_filter(with_filter(f'eventType eq "user.session.start" and {field} sw "/api"')) == []


def test_files_without_a_system_log_filter_are_skipped():
    data = copy.deepcopy(VALID)
    data["detection"] = {"explanation": "Splunk only.", "splunk": "index=main"}
    assert sc.check_system_log_filter(data) == []
    assert sc.check_datadog_variant(data) == []


def test_filter_comparisons_are_returned():
    assert sc.parse_filter('eventType sw "a.b" and x.y pr and not (z eq true)') == [
        ("eventType", "sw", "a.b"),
        ("x.y", "pr", None),
        ("z", "eq", "true"),
    ]


DD_OK = "source:okta @evt.name:user.session.start @evt.outcome:SUCCESS"
FILTER_OK = 'eventType eq "user.session.start" and outcome.result eq "SUCCESS"'


@pytest.mark.parametrize(
    "dd, filter_text",
    [
        (DD_OK, FILTER_OK),
        ("source:okta @evt.name:user.session.start", 'eventType eq "user.session.start"'),
        ("(source:okta) @evt.name:user.session.start", 'eventType eq "user.session.start"'),
        ("source:okta (@evt.name:user.session.start)", 'eventType eq "user.session.start"'),
        ("source:okta @evt.name:(user.session.start OR user.session.end)", 'eventType eq "user.session.start" or eventType eq "user.session.end"'),
        ('source:okta @evt.name:"user.session.start"', 'eventType eq "user.session.start"'),
        ("source:okta @evt.name:user.session.* -@evt.name:user.session.end", 'eventType sw "user.session"'),
        ("source:okta @evt.name:user.account.privilege.* @evt.outcome:SUCCESS", 'eventType sw "user.account.privilege" and outcome.result eq "SUCCESS"'),
        ("source:okta @evt.name:user.authentication* @evt.outcome:SUCCESS", 'eventType co "user.authentication" and outcome.result eq "SUCCESS"'),
        ('source:okta @transaction.detail.requestApiTokenId:* @evt.outcome:("SUCCESS" OR "ALLOW")', 'transaction.detail.requestApiTokenId pr and (outcome.result eq "SUCCESS" or outcome.result eq "ALLOW")'),
    ],
)
def test_datadog_variant_accepts_the_convention(dd, filter_text):
    data = with_filter(filter_text, datadog=dd)
    assert sc.check_datadog_variant(data) == []


@pytest.mark.parametrize(
    "dd, filter_text, fragment",
    [
        ("@evt.name:user.session.start @evt.outcome:SUCCESS", FILTER_OK, "include source:okta"),
        ("source:oktaX @evt.name:user.session.start @evt.outcome:SUCCESS", FILTER_OK, "include source:okta"),
        ("source:okta @evt.name:(user.session.starts OR user.session.end) @evt.outcome:SUCCESS", FILTER_OK, "does not match any Okta event type"),
        ("source:okta -@evt.name:user.session.start @evt.outcome:SUCCESS", FILTER_OK, "no matching @evt.name"),
        ("source:okta @evt.name:user.session.start @evt.outcome:SUCCESSFUL", FILTER_OK, "no @evt.outcome:SUCCESS"),
        ("source:okta @evt.name:user.session.start -@evt.outcome:SUCCESS", FILTER_OK, "no @evt.outcome:SUCCESS"),
        ("source:okta @evt.name:user.session.starts @evt.outcome:SUCCESS", FILTER_OK, "does not match any Okta event type"),
        ("source:okta @evt.name:user.session.end @evt.outcome:SUCCESS", FILTER_OK, "no matching @evt.name"),
        ("source:okta @evt.outcome:SUCCESS", FILTER_OK, "no matching @evt.name"),
        ("source:okta @evt.name:user.session.start", FILTER_OK, "no @evt.outcome:SUCCESS"),
        ("source:okta @evt.name:user.session.start @evt.outcome:FAILURE", FILTER_OK, "no @evt.outcome:SUCCESS"),
        ("source:okta @evt.name:user.account.priv.* @evt.outcome:SUCCESS", 'eventType sw "user.account.privilege" and outcome.result eq "SUCCESS"', "does not match any Okta event type"),
        ("   ", FILTER_OK, "non-empty"),
    ],
)
def test_datadog_variant_fails(dd, filter_text, fragment):
    problems = sc.check_datadog_variant(with_filter(filter_text, datadog=dd))
    assert any(fragment in problem for problem in problems), problems


def test_datadog_variant_at_the_detection_level_is_checked_too():
    data = copy.deepcopy(VALID)
    data["detection"]["datadog"] = "source:okta @evt.name:user.session.starts"
    assert sc.check_datadog_variant(data)


def test_datadog_check_leaves_filter_syntax_errors_to_the_filter_check():
    data = with_filter('eventType eq "user.session.start" and (', datadog=DD_OK)
    assert sc.check_datadog_variant(data) == []
    assert sc.check_system_log_filter(data)


@pytest.mark.parametrize("variant", [{"splunk": "index=main"}, {"datadog": "source:okta"}])
def test_variant_without_explanation_fails(variant):
    data = copy.deepcopy(VALID)
    data["detection"].update(variant)
    assert sc.check_variant_explanation(data)


@pytest.mark.parametrize("explanation", [None, "", "   ", ["list"]])
def test_variant_with_empty_explanation_fails(explanation):
    data = copy.deepcopy(VALID)
    data["detection"].update({"splunk": "index=main", "explanation": explanation})
    assert sc.check_variant_explanation(data)


def test_nested_datadog_variant_without_explanation_fails():
    assert sc.check_variant_explanation(with_filter(FILTER_OK, datadog=DD_OK))


def test_variant_with_explanation_passes():
    data = with_filter(FILTER_OK, datadog=DD_OK)
    data["detection"]["explanation"] = "The Datadog query matches the same event as the System Log filter."
    assert sc.check_variant_explanation(data) == []


def test_filter_only_detection_needs_no_explanation():
    assert sc.check_variant_explanation(VALID) == []


# -------- System Log field names ---------

@pytest.mark.parametrize(
    "field",
    [
        "outcome.result",
        "target.displayName",
        "client.ipAddress",
        "debugContext.debugData.anythingGoes",
        "transaction.detail.anything",
        "target.detailEntry.MethodTypeUsed",
        "authenticationContext.authenticatorContext.binaryIdentifier",
    ],
)
def test_documented_fields_are_accepted(field):
    data = with_filter(f'eventType eq "user.session.start" and {field} eq "x"')
    assert sc.check_system_log_filter(data) == []


@pytest.mark.parametrize("field", ["result", "client.ipAdress", "actor.altId", "outcome.results", "debugContext.other"])
def test_unknown_field_fails(field):
    problems = sc.check_system_log_filter(with_filter(f'eventType eq "user.session.start" and {field} eq "x"'))
    assert problems and "not a documented System Log field" in problems[0]


def test_array_index_in_a_field_fails():
    problems = sc.check_system_log_filter(with_filter('eventType eq "user.session.start" and target.0.displayName eq "x"'))
    assert problems and "indexes an array" in problems[0]


def test_fields_can_be_overridden_for_a_new_field():
    data = with_filter('eventType eq "user.session.start" and brand.new eq "x"')
    assert sc.check_system_log_filter(data)
    assert sc.check_system_log_filter(data, log_fields={"brand.new", "eventType"}) == []


@pytest.mark.parametrize("field", ["debugContext.debugData.", "debugContext..x", ".actor.id", "actor..id"])
def test_empty_path_segments_fail(field):
    assert "empty path segment" in sc.field_problem(field, sc.load_log_fields())


def test_array_index_under_an_open_map_fails():
    assert "indexes an array" in sc.field_problem("target.changeDetails.to.0.value", sc.load_log_fields())


@pytest.mark.parametrize("field", ["actor", "outcome", "client.userAgent", "target", "debugContext"])
def test_container_objects_are_not_filterable_fields(field):
    assert sc.field_problem(field, sc.load_log_fields())


def test_a_repeated_bad_field_is_reported_once():
    problems = sc.check_system_log_filter(with_filter('eventType eq "user.session.start" and badField co "a" and badField co "b"'))
    assert len([p for p in problems if "badField" in p]) == 1


def test_every_field_in_log_fields_csv_is_documented():
    """logs/log_fields.csv and tests/okta_log_fields.txt must not drift apart (for example PostalCode vs postalCode)."""
    import csv
    import os
    known = sc.load_log_fields()
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "logs", "log_fields.csv")
    with open(path, newline="", encoding="utf-8") as f:
        rows = list(csv.reader(f))

    def is_container(name):
        return any(field.startswith(name + ".") for field in known)

    # Section rows ("Client", "Event.AuthenticationContext") start with a capital letter; container objects such as
    # outcome or request.ipChain have documented fields beneath them and cannot be filtered on directly.
    names = [
        row[0].replace("[]", "")
        for row in rows
        if row and row[0] and row[0][0].islower() and " " not in row[0] and not is_container(row[0].replace("[]", ""))
    ]
    assert len(names) >= 50, f"only {len(names)} fields were checked; the row filter is skipping too much"
    bad = [n for n in names if sc.field_problem(n, known)]
    assert not bad, f"fields in logs/log_fields.csv that are not in tests/okta_log_fields.txt: {bad}"



def test_super_admin_password_rule_matches_on_the_protected_action_ids():
    """Protected actions are identified by target.id (for example RESET_FACTORS_ON_SUPER_ADMIN); display text is not stable."""
    import os
    import yaml
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "detections", "protected_action_super_admin_password_reset.yml")
    with open(path, encoding="utf-8") as f:
        text = yaml.safe_load(f)["detection"]["okta_systemlog"]["OIE"]
    assert 'target.id eq "RESET_PASSWORD_ON_SUPER_ADMIN"' in text
    assert 'target.id eq "EXPIRE_PASSWORD_ON_SUPER_ADMIN"' in text
    assert "displayName" not in text
