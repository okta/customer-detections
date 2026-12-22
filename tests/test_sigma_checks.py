"""Validates the Sigma twins and the pairing of each twin with its System Log detection or hunt.

The first half runs on the files in the repo. The second half proves that every check fails on a deliberately
broken example, so a check that stops working is noticed.
"""

import copy
import os
import warnings

import pytest
import yaml
import yamllint.config
import yamllint.linter

import schema_checks
import sigma_checks as sc

REPO_ROOT = sc.REPO_ROOT
BASE_REF = os.environ.get("DETECTIONS_BASE_REF", "origin/master")
SIGMA_FILES = sc.sigma_files()
SYSTEM_LOG_FILES = sc.system_log_files()
YAMLLINT_SIGMA = os.path.join(REPO_ROOT, ".yamllint-sigma")


def absolute(path):
    return os.path.join(REPO_ROOT, path)


def load_system_log(path):
    with open(absolute(path), "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


# -------- the Sigma files in the repo ---------

@pytest.mark.parametrize("path", SIGMA_FILES)
def test_sigma_file_parses(path):
    try:
        sc.load_documents(absolute(path))
    except sc.SigmaFileError as error:
        pytest.fail(str(error))


CHECK_CASES = [
    pytest.param(name, path, id=f"{name}-{path}") for name in sc.FILE_CHECKS for path in SIGMA_FILES
]


@pytest.mark.parametrize("name,path", CHECK_CASES)
def test_sigma_checks(name, path):
    documents = sc.load_documents(absolute(path))
    if name == "correlation":
        others = [p for p in SIGMA_FILES if p != path]
        problems = sc.check_correlation(documents, path, known_references=sc.all_references(others))
    else:
        problems = sc.FILE_CHECKS[name](documents, path)
    if problems:
        pytest.fail(f"{name} check failed in {path}:\n  - " + "\n  - ".join(problems))


WARNING_CASES = [
    pytest.param(name, path, id=f"{name}-{path}") for name in sc.WARNING_CHECKS for path in SIGMA_FILES
]


@pytest.mark.parametrize("name,path", WARNING_CASES)
def test_sigma_recommendations_warn(name, path):
    for problem in sc.WARNING_CHECKS[name](sc.load_documents(absolute(path)), path):
        warnings.warn(f"{path}: {problem}", UserWarning, stacklevel=1)


@pytest.mark.parametrize("path", SIGMA_FILES)
def test_sigma_yamllint(path):
    """Sigma files use 4-space indentation, so they are linted with .yamllint-sigma."""
    conf = yamllint.config.YamlLintConfig(file=YAMLLINT_SIGMA)
    with open(absolute(path), "r", encoding="utf-8") as f:
        problems = list(yamllint.linter.run(f.read(), conf, path))
    assert not problems, f"yamllint problems in {path}:\n  - " + "\n  - ".join(
        f"line {p.line}: {p.desc} ({p.rule})" for p in problems
    )


@pytest.mark.parametrize("field", ["id", "name"])
def test_sigma_ids_and_names_are_unique_across_files(field):
    """A correlation refers to a rule by its name or id, so neither may repeat."""
    seen = {}
    duplicates = []
    for path in SIGMA_FILES:
        for document in sc.load_documents(absolute(path)):
            value = document.get(field)
            if value is None:
                continue
            if value in seen and seen[value] != path:
                duplicates.append(f"{value} in {seen[value]} and {path}")
            seen.setdefault(value, path)
    assert not duplicates, f"Sigma {field}s must be unique across files:\n  - " + "\n  - ".join(duplicates)


def test_sigma_files_are_only_in_the_twin_folders():
    """A Sigma file in detections/ or hunts/ would fail the System Log tests with a confusing message."""
    misplaced = []
    for path in SYSTEM_LOG_FILES:
        with open(absolute(path), "r", encoding="utf-8") as f:
            if sc.looks_like_sigma(f.read()):
                misplaced.append(path)
    assert not misplaced, (
        "These files are Sigma rules; move them to " + " or ".join(sorted(sc.TWIN_DIRS.values())) + ":\n  - "
        + "\n  - ".join(misplaced)
    )


def test_every_twin_folder_file_is_in_a_known_folder():
    known = tuple(sc.TWIN_DIRS.values())
    stray = []
    for root, _dirs, names in os.walk(absolute(sc.SIGMA_DIR)):
        folder = os.path.relpath(root, REPO_ROOT).replace(os.sep, "/")
        stray += [f"{folder}/{n}" for n in names if n.endswith((".yml", ".yaml")) and folder not in known]
    assert not stray, f"Sigma files must be in one of {sorted(known)}:\n  - " + "\n  - ".join(stray)


# -------- the pairs ---------

@pytest.mark.parametrize("path", SIGMA_FILES)
def test_sigma_twin_has_a_system_log_file(path):
    twin = sc.system_log_of(path)
    assert os.path.exists(absolute(twin)), f"{path} has no System Log file; expected {twin}"


PAIRS = [path for path in SIGMA_FILES if os.path.exists(absolute(sc.system_log_of(path)))]


@pytest.mark.parametrize("path", PAIRS)
def test_pair_matches(path):
    documents = sc.load_documents(absolute(path))
    data = load_system_log(sc.system_log_of(path))
    problems = sc.check_pair(documents, data, path, sc.system_log_of(path))
    if problems:
        pytest.fail(f"{path} and {sc.system_log_of(path)} do not match:\n  - " + "\n  - ".join(problems))


@pytest.mark.parametrize("path", PAIRS)
def test_pair_metadata_warns(path):
    documents = sc.load_documents(absolute(path))
    data = load_system_log(sc.system_log_of(path))
    for problem in sc.check_pair_metadata(documents, data, path, sc.system_log_of(path)):
        warnings.warn(f"{sc.system_log_of(path)}: {problem}", UserWarning, stacklevel=1)


def test_files_without_a_twin_are_reported():
    """Existing files get twins over time (backfill), so this is one warning, not a failure."""
    missing = [p for p in SYSTEM_LOG_FILES if not os.path.exists(absolute(sc.twin_of(p)))]
    if missing:
        warnings.warn(
            f"{len(missing)} of {len(SYSTEM_LOG_FILES)} detections and hunts have no Sigma twin yet "
            f"(for example {', '.join(missing[:3])})",
            UserWarning,
            stacklevel=1,
        )


def test_new_files_arrive_with_a_twin():
    """A detection or hunt added in this change needs a Sigma twin: a warning now, a failure once
    REQUIRE_TWIN_FOR_NEW_FILES is True."""
    if not schema_checks.base_ref_available(BASE_REF):
        if os.environ.get("CI"):
            pytest.fail(
                f"Base ref {BASE_REF} not found. Fetch it first: git fetch origin master:refs/remotes/origin/master"
            )
        pytest.skip(f"Base ref {BASE_REF} not found; run 'git fetch origin master' to enable this check")
    try:
        base_commit = schema_checks.merge_base(BASE_REF)
        added = sc.added_system_log_files(base_commit)
    except RuntimeError as error:
        if os.environ.get("CI"):
            pytest.fail(str(error))
        pytest.skip(str(error))
    bad_ids = [f"{p}: {problem}" for p in added if (problem := sc.new_system_log_id_problem(load_system_log(p)))]
    assert not bad_ids, "New detections and hunts need a UUID v4 id:\n  - " + "\n  - ".join(bad_ids)
    missing = [p for p in added if not os.path.exists(absolute(sc.twin_of(p)))]
    if not missing:
        return
    message = "New detections and hunts need a Sigma twin with the same file name: " + ", ".join(
        f"{p} (expected {sc.twin_of(p)})" for p in missing
    )
    if sc.REQUIRE_TWIN_FOR_NEW_FILES:
        pytest.fail(message)
    warnings.warn(message, UserWarning, stacklevel=1)


# -------- each check fails on a broken example ---------

SYSTEM_LOG = {
    "title": "Multiple Administrator Privileges Revoked by One Actor",
    "id": "4163f7ec697c4f4fbf87034f2c1dc24e",
    "created_date": "2026-12-16",
    "modified_date": "2026-12-16",
    "detection": {
        "okta_systemlog": {"OIE": 'eventType eq "user.account.privilege.revoke" and outcome.result eq "SUCCESS"'}
    },
}

RULE = {
    "title": "Okta Administrator Privileges Revoked",
    "id": "4163f7ec-697c-4f4f-bf87-034f2c1dc24e",
    "name": "okta_admin_privileges_revoked",
    "status": "test",
    "description": "Matches each successful administrator privilege revocation.",
    "references": ["https://developer.okta.com/docs/reference/api/event-types/"],
    "author": "Okta",
    "date": "2026-12-16",
    "tags": ["attack.impact", "attack.t1531"],
    "logsource": {"product": "okta", "service": "okta"},
    "detection": {
        "selection": {"eventType": "user.account.privilege.revoke", "outcome.result": "SUCCESS"},
        "condition": "selection",
    },
    "falsepositives": ["Single revocations during normal offboarding."],
    "level": "informational",
}

CORRELATION = {
    "title": "Multiple Administrator Privileges Revoked by One Actor",
    "id": "678c45e7-8b8f-4122-a6ad-1e8851028146",
    "status": "test",
    "description": "One actor revoked administrator privileges from several administrators.",
    "references": ["https://developer.okta.com/docs/reference/api/event-types/"],
    "author": "Okta",
    "date": "2026-12-16",
    "tags": ["attack.impact", "attack.t1531"],
    "correlation": {
        "type": "value_count",
        "rules": ["okta_admin_privileges_revoked"],
        "group-by": ["actor.alternateId"],
        "timespan": "6h",
        "condition": {"gte": 3, "field": "target.alternateId"},
    },
    "falsepositives": ["Planned offboarding."],
    "level": "medium",
}


def good_documents():
    return [copy.deepcopy(RULE), copy.deepcopy(CORRELATION)]


def changed(index=0, **changes):
    """Good documents where document[index] gets the given top-level changes; None removes a key."""
    documents = good_documents()
    for key, value in changes.items():
        if value is None:
            documents[index].pop(key, None)
        else:
            documents[index][key] = value
    return documents


def with_detection(**changes):
    documents = good_documents()
    for key, value in changes.items():
        documents[0]["detection"][key] = value
    return documents


def with_correlation(**changes):
    documents = good_documents()
    documents[1]["correlation"].update(changes)
    return documents


def test_the_good_example_passes_every_check():
    documents = good_documents()
    for name, check in sc.FILE_CHECKS.items():
        path = "sigma/detections/okta_admin_privileges_revoked.yml"
        assert check(documents, path) == [], name
    for name, check in sc.WARNING_CHECKS.items():
        assert check(documents) == [], name
    assert sc.check_pair(documents, SYSTEM_LOG) == []
    assert sc.check_pair_metadata(documents, SYSTEM_LOG) == []


BAD_DOCUMENTS = {
    "file_name": "bad name.yml",
    "required_fields": changed(title=None),
    "ids": changed(id="4163f7ec697c4f4fbf87034f2c1dc24e"),
    "status_and_level": changed(level="severe"),
    "dates": changed(date="16/12/2026"),
    "tags": changed(tags=["attack.t99"]),
    "logsource": changed(logsource={"product": "windows", "service": "okta"}),
    "detection": with_detection(condition="selection and other"),
    "event_types": with_detection(selection={"eventType": "user.not.a.real.event"}),
    "field_names": with_detection(selection={"eventType": "user.session.start", "result": "FAILURE"}),
    "correlation": with_correlation(rules=["no_such_rule"]),
}


@pytest.mark.parametrize("name", sorted(BAD_DOCUMENTS))
def test_check_fails_on_a_broken_example(name):
    documents = BAD_DOCUMENTS[name]
    path = "sigma/detections/okta_admin_privileges_revoked.yml"
    if name == "file_name":
        assert sc.check_file_name(good_documents(), "sigma/detections/Bad name.yml")
    else:
        assert sc.FILE_CHECKS[name](documents, path)


def test_every_check_has_a_broken_example():
    assert set(BAD_DOCUMENTS) == set(sc.FILE_CHECKS)


@pytest.mark.parametrize(
    "documents",
    [
        changed(1, id="4163f7ec-697c-4f4f-bf87-034f2c1dc24e"),  # repeats the id of document 1
        changed(id="4163F7EC-697C-4F4F-BF87-034F2C1DC24E"),  # uppercase
        changed(id="4163f7ec-697c-1f4f-bf87-034f2c1dc24e"),  # not version 4
        changed(id=None),
    ],
)
def test_id_problems(documents):
    assert sc.check_ids(documents) or sc.check_required_fields(documents)


@pytest.mark.parametrize(
    "documents",
    [
        changed(date="2026-12-16", modified="2026-12-01"),
        changed(date="2999-01-01"),
        changed(modified="not a date"),
    ],
)
def test_date_problems(documents):
    assert sc.check_dates(documents)


def test_dates_accept_yaml_dates_and_strings():
    import datetime

    assert sc.check_dates(changed(date=datetime.date(2026, 12, 16))) == []
    assert sc.check_dates(changed(date="2026-12-16", modified="2026-12-17")) == []


@pytest.mark.parametrize(
    "documents",
    [
        changed(logsource={"product": "okta"}),
        with_detection(condition="1 of nothing*"),
        with_detection(condition=""),
        with_detection(condition=None),
        with_detection(selection={}),
    ],
)
def test_rule_structure_problems(documents):
    assert sc.check_logsource(documents) + sc.check_detection(documents)


def test_rule_without_event_type_is_flagged():
    documents = with_detection(selection={"outcome.result": "SUCCESS"})
    assert any("eventType" in p for p in sc.check_event_types(documents))


@pytest.mark.parametrize(
    "changes",
    [
        {"type": "nonsense"},
        {"rules": []},
        {"timespan": "six hours"},
        {"timespan": "6"},
        {"condition": {"gte": 3, "lte": 9, "field": "target.alternateId"}},
        {"condition": {"gte": "three", "field": "target.alternateId"}},
        {"condition": {"gte": 3}},
        {"condition": 3},
        {"group-by": "actor.alternateId"},
    ],
)
def test_correlation_problems(changes):
    assert sc.check_correlation(with_correlation(**changes))


def test_correlation_can_reference_a_rule_in_another_file_or_by_id():
    documents = with_correlation(rules=["rule_in_another_file", RULE["id"]])
    assert sc.check_correlation(documents) != []
    assert sc.check_correlation(documents, known_references={"rule_in_another_file"}) == []


def test_event_count_needs_no_field():
    documents = with_correlation(type="event_count", condition={"gte": 5})
    assert sc.check_correlation(documents) == []


def test_recommended_fields_and_group_by_warn():
    assert sc.check_recommended_fields(changed(description=None))
    documents = good_documents()
    del documents[1]["correlation"]["group-by"]
    assert sc.check_correlation_group_by(documents)


# -------- pair checks ---------

def system_log(**changes):
    data = copy.deepcopy(SYSTEM_LOG)
    data.update(changes)
    return data


def filter_data(text):
    return system_log(detection={"okta_systemlog": {"OIE": text}})


@pytest.mark.parametrize(
    "data",
    [
        system_log(id="5163f7ec697c4f4fbf87034f2c1dc24e"),
        system_log(id=None),
        filter_data('eventType eq "user.account.privilege.grant" and outcome.result eq "SUCCESS"'),
        filter_data('eventType eq "user.account.privilege.revoke" or eventType eq "user.account.privilege.grant"'),
        filter_data('eventType sw "user.account.privilege"'),
    ],
)
def test_pair_fails_when_files_disagree(data):
    assert sc.check_pair(good_documents(), data)


def test_legacy_system_log_id_may_differ_from_the_twin_id():
    """Existing detections keep ids that are not UUID v4 so customer integrations do not break."""
    assert sc.check_pair(good_documents(), system_log(id="0123456789abcdef0123456789abcdef")) == []
    assert sc.check_pair(good_documents(), system_log(id="a1b2c3")) == []


def test_new_system_log_files_need_a_uuid4_id():
    assert sc.new_system_log_id_problem(SYSTEM_LOG) is None
    assert sc.new_system_log_id_problem(system_log(id="0123456789abcdef0123456789abcdef"))
    assert sc.new_system_log_id_problem(system_log(id=None))


def test_pair_event_types_compare_operators():
    documents = good_documents()
    documents[0]["detection"]["selection"] = {"eventType|startswith": "user.account.privilege"}
    assert sc.check_pair(documents, filter_data('eventType sw "user.account.privilege"')) == []
    assert sc.check_pair(documents, filter_data('eventType eq "user.account.privilege"'))


def test_pair_event_type_lists_match_in_any_order():
    documents = good_documents()
    documents[0]["detection"]["selection"] = {
        "eventType": ["user.account.privilege.revoke", "user.account.privilege.grant"]
    }
    data = filter_data('eventType eq "user.account.privilege.grant" or eventType eq "user.account.privilege.revoke"')
    assert sc.check_pair(documents, data) == []


@pytest.mark.parametrize(
    "data",
    [
        system_log(title="A different title"),
        system_log(created_date="2026-01-01", modified_date="2026-01-01"),
        system_log(modified_date="2026-12-20"),
    ],
)
def test_pair_metadata_warns_on_differences(data):
    assert sc.check_pair_metadata(good_documents(), data)


def test_pair_metadata_accepts_a_matching_modified_date():
    documents = good_documents()
    documents[0]["modified"] = "2026-12-20"
    assert sc.check_pair_metadata(documents, system_log(modified_date="2026-12-20")) == []


# -------- paths and loading ---------

def test_twin_paths_round_trip():
    assert sc.twin_of("detections/example_rule.yml") == "sigma/detections/example_rule.yml"
    assert sc.twin_of("hunts/hunt_example.yml") == "sigma/hunts/hunt_example.yml"
    assert sc.system_log_of("sigma/hunts/hunt_example.yml") == "hunts/hunt_example.yml"
    with pytest.raises(ValueError):
        sc.system_log_of("sigma/other/hunt_example.yml")


def test_looks_like_sigma():
    assert sc.looks_like_sigma("title: x\nlogsource:\n    product: okta\n")
    assert sc.looks_like_sigma("title: x\ncorrelation:\n    type: event_count\n")
    assert not sc.looks_like_sigma("title: x\ndetection:\n  okta_systemlog:\n    OIE: x\n")


def test_load_documents_rejects_bad_files(tmp_path):
    for name, text in {"broken.yml": "title: [unclosed\n", "empty.yml": "", "list.yml": "- one\n- two\n"}.items():
        path = tmp_path / name
        path.write_text(text)
        with pytest.raises(sc.SigmaFileError):
            sc.load_documents(str(path))


def test_load_documents_reads_every_document(tmp_path):
    path = tmp_path / "two_documents.yml"
    path.write_text("title: one\n---\ntitle: two\n")
    assert [d["title"] for d in sc.load_documents(str(path))] == ["one", "two"]


def test_unknown_document_is_reported():
    assert sc.check_required_fields([{"title": "x", "id": "y"}])


# -------- Sigma specification edge cases ---------

@pytest.mark.parametrize(
    "tag",
    ["attack.initial_access", "attack.privilege_escalation", "attack.defense_evasion", "attack.t1531.001",
     "attack.g0007", "attack.s0154", "attack.m1032"],
)
def test_attack_tags_in_sigma_form_are_accepted(tag):
    assert sc.check_tags(changed(tags=[tag])) == []


@pytest.mark.parametrize("tag", ["attack.initial-access", "attack.T1531", "attack.t15", "Attack.impact", "attack."])
def test_malformed_attack_tags_fail(tag):
    assert sc.check_tags(changed(tags=[tag]))


@pytest.mark.parametrize(
    "field,operator",
    [
        ("eventType|contains", "co"),
        ("eventType|contains|all", "co"),
        ("eventType|all|contains", "co"),
        ("eventType|startswith|cased", "sw"),
        ("eventType|endswith", "ew"),
    ],
)
def test_chained_modifiers_map_to_one_operator(field, operator):
    documents = with_detection(selection={field: "user.account"})
    assert sc.sigma_event_types(documents) == {(operator, "user.account")}


@pytest.mark.parametrize("field", ["eventType|re", "eventType|windash", "eventType|contains|re"])
def test_unsupported_event_type_modifiers_fail(field):
    assert sc.check_event_types(with_detection(selection={field: "user.account"}))


def test_event_type_text_in_another_field_is_not_an_event_type_match():
    documents = with_detection(selection={"displayMessage": "eventType seen"})
    assert any("does not match on eventType" in p for p in sc.check_event_types(documents))


@pytest.mark.parametrize(
    "condition",
    ["1 of selection_*", "2 of selection_*", "all of selection_*", "all of them", "1 of them",
     "selection_a and not filter_x", "(selection_a or selection_b) and not filter_x"],
)
def test_quantified_conditions_pass(condition):
    documents = with_detection(
        selection_a={"eventType": "user.account.privilege.revoke"},
        selection_b={"eventType": "user.account.privilege.grant"},
        filter_x={"outcome.result": "FAILURE"},
        condition=condition,
    )
    del documents[0]["detection"]["selection"]
    assert sc.check_detection(documents) == []


def test_a_number_is_not_a_search_identifier():
    assert sc.check_detection(with_detection(condition="2 of selection*")) == []


def test_pipe_aggregation_is_rejected_with_a_clear_message():
    problems = sc.check_detection(with_detection(condition="selection | count() by actor.alternateId > 3"))
    assert problems and "correlation" in problems[0]


def test_keyword_search_identifiers_are_rejected():
    assert sc.check_detection(with_detection(keywords=["failed", "denied"], condition="selection or keywords"))


def test_modified_date_in_the_future_fails():
    assert sc.check_dates(changed(modified="2999-01-01"))


def test_names_must_be_unique_and_well_formed():
    documents = good_documents()
    documents[1]["name"] = documents[0]["name"]
    assert sc.check_ids(documents)
    assert sc.check_ids(changed(name="Not A Good Name"))


@pytest.mark.parametrize("percentile", [None, 101, -1, "95", True])
def test_value_percentile_needs_a_percentile(percentile):
    condition = {"gt": 3, "field": "target.alternateId"}
    if percentile is not None:
        condition["percentile"] = percentile
    assert sc.check_correlation(with_correlation(type="value_percentile", condition=condition))


def test_value_percentile_with_a_percentile_passes():
    condition = {"gt": 3, "field": "target.alternateId", "percentile": 95}
    assert sc.check_correlation(with_correlation(type="value_percentile", condition=condition)) == []


@pytest.mark.parametrize("value", ["two", True, 2.5])
def test_temporal_condition_value_must_be_a_whole_number(value):
    documents = with_correlation(type="temporal")
    documents[1]["correlation"]["condition"] = {"gte": value}
    assert sc.check_correlation(documents)


def test_temporal_condition_is_optional_but_validated():
    assert sc.check_correlation(with_correlation(type="temporal")) == []
    documents = with_correlation(type="temporal")
    del documents[1]["correlation"]["condition"]
    assert sc.check_correlation(documents) == []
    assert sc.check_correlation(with_correlation(type="temporal", condition={"gte": 2, "lte": 5}))
    assert sc.check_correlation(with_correlation(type="temporal", condition={"gte": 2})) == []


@pytest.mark.parametrize("correlation_type", ["event_count", "value_sum", "temporal"])
def test_group_by_warning_covers_every_correlation_type(correlation_type):
    documents = with_correlation(type=correlation_type)
    del documents[1]["correlation"]["group-by"]
    assert sc.check_correlation_group_by(documents)


# -------- style guidance from the Sigma documentation (warnings) ---------

@pytest.mark.parametrize(
    "field,value",
    [
        ("title", "Detects when an administrator is removed"),
        ("description", "Detects if a user is locked out."),
        ("description", "This rule matches every revocation."),
    ],
)
def test_wording_warns(field, value):
    assert sc.check_wording(changed(**{field: value}))


@pytest.mark.parametrize("value", ["Detects one actor revoking several administrators.", "Matches each revocation."])
def test_wording_accepts_other_descriptions(value):
    assert sc.check_wording(changed(description=value)) == []


@pytest.mark.parametrize("condition", ["1 of them", "all of them", "2 of them", "selection and 1 of them"])
def test_of_them_warns(condition):
    assert sc.check_of_them(with_detection(condition=condition))


def test_of_pattern_does_not_warn():
    assert sc.check_of_them(with_detection(condition="1 of selection*")) == []


def test_unknown_sigma_field_fails():
    problems = sc.check_field_names(with_detection(selection={"result": "FAILURE"}))
    assert problems and "not a documented System Log field" in problems[0]


def test_documented_sigma_fields_pass():
    documents = with_detection(selection={"outcome.result|contains": "FAIL", "debugContext.debugData.x": "y"})
    assert sc.check_field_names(documents) == []


def test_unknown_field_in_correlation_group_by_fails():
    problems = sc.check_field_names(with_correlation(**{"group-by": ["actor.altId"]}))
    assert problems and "group-by" in problems[0]


def test_documented_group_by_field_passes():
    assert sc.check_field_names(with_correlation(**{"group-by": ["actor.alternateId"]})) == []


def test_non_string_selection_keys_are_ignored():
    assert sc.check_field_names(with_detection(selection={1: "x"})) == []
