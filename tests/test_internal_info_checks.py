"""Scans every file in the repo for internal information, and proves each rule fails on a deliberately bad example.

Fake secrets and internal names are assembled from pieces at run time so that this file does not trip secret
scanners itself. This file, internal_info_checks.py and the allowlist are not scanned.
"""

import warnings

import pytest

import internal_info_checks as ic

ALLOWLIST = ic.load_allowlist()
FILES = ic.repo_files()
_SCANS = {}


def scan_once(path):
    """Scan each file once; the repo scan and the stale-entry test share the result."""
    if path not in _SCANS:
        _SCANS[path] = ic.scan_file(path)
    return _SCANS[path]


def findings_for(text, path="detections/example.yml"):
    return ic.scan_text(path, text)


def rules_for(text, path="detections/example.yml"):
    return {f.rule for f in findings_for(text, path)}


# -------- the repo scan ---------

@pytest.mark.parametrize("path", FILES)
def test_no_internal_information(path):
    """An error finding that the allowlist does not cover fails the file; a warning is only reported."""
    findings = scan_once(path)
    reported, _ = ic.apply_allowlist(findings, ALLOWLIST)
    for finding in reported:
        if finding.severity == ic.WARN:
            warnings.warn(str(finding), UserWarning, stacklevel=1)
    errors = [f for f in reported if f.severity == ic.ERROR]
    if errors:
        pytest.fail(
            "Possible internal information in a public repo (fix it, or add an entry with a reason to "
            "tests/internal_info_allowlist.yml):\n  - " + "\n  - ".join(str(f) for f in errors)
        )


def test_allowlist_entries_are_well_formed():
    assert ic.check_allowlist_entries(ALLOWLIST) == []


def test_allowlist_has_no_stale_entries():
    """An entry that matches nothing is a leftover that could hide a future leak; remove it."""
    used = set()
    for path in FILES:
        _, used_here = ic.apply_allowlist(scan_once(path), ALLOWLIST)
        used |= used_here
    stale = [ALLOWLIST[i] for i in range(len(ALLOWLIST)) if i not in used]
    assert not stale, f"allowlist entries that match nothing: {stale}"


# -------- each rule fails on a bad example ---------

BAD_EXAMPLES = {
    "ticket-key": "references:\n  - see " + "DET" + "OPS-12345\n",
    "internal-host": "description: see " + "okta" + "inc.atlassian.net/browse/X\n",
    "slack-reference": "description: announce in #" + "dco-oid-collab\n",
    "internal-email": "author:\n  - " + "svc" + "-detections@okta.com\n",
    "okta-object-id": "description: group 00g" + "abc12345defgh6789\n",
    "internal-tenant": "description: seen in " + "okta-on-" + "okta\n",
    "tenant-url": "description: https://" + "northwind-admin" + ".okta.com/admin\n",
    "secret-aws-key": "key: " + "AKIA" + "ABCDEFGHIJKLMNOP\n",
    "secret-slack-token": "token: " + "xox" + "b-1234567890-abcdefghij\n",
    "secret-slack-webhook": "url: https://hooks." + "slack.com/services/" + "T01234567/B01234567/abcdefghij\n",
    "secret-github-token": "token: " + "ghp" + "_" + "a" * 36 + "\n",
    "secret-private-key": "-----BEGIN " + "RSA PRIVATE KEY-----\n",
    "secret-okta-api-token": "header: SS" + "WS " + "00" + "a" * 40 + "\n",
    "secret-google-api-key": "key: " + "AIza" + "a" * 35 + "\n",
    "secret-llm-api-key": "key: " + "sk" + "-ant-" + "a" * 40 + "\n",
    "ip-address": 'eventType eq "x" and client.ipAddress eq "8.8.4.4"\n',
}


@pytest.mark.parametrize("rule", sorted(BAD_EXAMPLES))
def test_rule_fails_on_bad_example(rule):
    findings = [f for f in findings_for(BAD_EXAMPLES[rule]) if f.rule == rule]
    assert findings, f"rule {rule} did not flag its bad example"
    assert all(f.severity == ic.ERROR for f in findings)


def test_every_error_rule_has_a_bad_example():
    error_rules = {r.name for r in ic.RULES if r.severity == ic.ERROR}
    assert error_rules == set(BAD_EXAMPLES)


# -------- things that must not be flagged ---------

@pytest.mark.parametrize(
    "text",
    [
        "author:\n  - rafa.bono@okta.com\n",
        "author:\n  - jane.o'neil@okta.com\n  - ana-maria.lopez2@okta.com\n",
        "see https://help.okta.com/oie/en-us/content/topics/itp/detections.htm\n",
        "see https://sec.okta.com/ and https://developer.okta.com/docs/ and https://www.okta.com/\n",
        "use https://{yourOktaDomain}.okta.com/api/v1/logs and https://your-org.okta.com\n",
        "CVE-2026-114938 and T1621 and UTF-8 and AES-256\n",
        "eventType eq \"user.session.start\" and client.ipAddress eq \"203.0.113.7\"\n",
        "version 10.0.19045.4170 and 0.0.0.0 and 127.0.0.1\n",
        "an ordinary sentence about notify your internal security team\n",
    ],
)
def test_clean_text_is_not_flagged(text):
    assert [f for f in findings_for(text) if f.severity == ic.ERROR] == []


@pytest.mark.parametrize(
    "text",
    [
        "host northwind-admin.okta.com in a query\n",
        "https://" + "yourbank" + ".okta.com/admin\n",
        "see " + "examplebank" + ".oktapreview.com\n",
    ],
)
def test_tenant_hosts_are_flagged_with_or_without_a_scheme(text):
    assert "tenant-url" in rules_for(text)


def test_lowercase_ticket_keys_are_flagged():
    assert "ticket-key" in rules_for("see " + "det" + "ops-12345\n")


def test_personal_email_pattern():
    assert ic.is_personal_okta_email("rafa.bono@okta.com")
    assert ic.is_personal_okta_email("Ana-Maria.Lopez2@okta.com")
    assert not ic.is_personal_okta_email("system@okta.com")
    assert not ic.is_personal_okta_email("svc-detections@okta.com")
    assert not ic.is_personal_okta_email("security.team@okta.com")
    assert not ic.is_personal_okta_email("dco.oncall@okta.com")
    assert not ic.is_personal_okta_email("jane.smith@example.com")


def test_ip_rule_only_applies_to_query_files():
    text = 'client.ipAddress eq "8.8.4.4"'
    assert "ip-address" in rules_for(text, "detections/x.yml")
    assert "ip-address" in rules_for(text, "hunts/hunt_x.yml")
    assert "ip-address" not in rules_for(text, "sample_osquery_checks/Cross/x.yml")
    assert "ip-address" not in rules_for(text, "logs/log_fields.csv")


# -------- warnings do not fail ---------

WARNING_EXAMPLES = {
    "cloud-storage-link": "icon: https://d3n9k2oypanvt7.cloudfront.net/static/image/icon.png\n",
    "undefanged-abuse-host": "contacts webhook.site for exfiltration\n",
    "internal-tooling-name": "notify " + "Sec" + "Ops in Slack\n",
}


@pytest.mark.parametrize("rule", sorted(WARNING_EXAMPLES))
def test_warning_rules_warn_and_do_not_fail(rule):
    findings = [f for f in findings_for(WARNING_EXAMPLES[rule]) if f.rule == rule]
    assert findings and all(f.severity == ic.WARN for f in findings)


def test_defanged_abuse_host_is_not_flagged():
    assert "undefanged-abuse-host" not in rules_for("contacts webhook[.]site\n")


def test_every_warning_rule_has_an_example():
    warn_rules = {r.name for r in ic.RULES if r.severity == ic.WARN}
    assert warn_rules == set(WARNING_EXAMPLES)


# -------- the allowlist ---------

def finding(path="detections/a.yml", rule="internal-email", text="system@okta.com"):
    return ic.Finding(path, 1, rule, ic.ERROR, text, "x")


def entry(**changes):
    base = {"rule": "internal-email", "match": "system@okta.com", "reason": "Okta's built-in system actor."}
    base.update(changes)
    return base


def test_allowlist_allows_exact_match_case_insensitively():
    reported, used = ic.apply_allowlist([finding(text="System@Okta.com")], [entry()])
    assert reported == [] and used == {0}


def test_allowlist_is_limited_to_its_paths():
    scoped = entry(paths=["detections/a.yml"])
    assert ic.apply_allowlist([finding("detections/a.yml")], [scoped])[0] == []
    assert len(ic.apply_allowlist([finding("detections/b.yml")], [scoped])[0]) == 1


def test_allowlist_does_not_allow_other_text_or_rules():
    assert len(ic.apply_allowlist([finding(text="other@okta.com")], [entry()])[0]) == 1
    assert len(ic.apply_allowlist([finding(rule="ticket-key")], [entry()])[0]) == 1


@pytest.mark.parametrize(
    "bad",
    [
        entry(rule="no-such-rule"),
        entry(match=""),
        entry(reason="ok"),
        entry(paths="detections/a.yml"),
        "not a mapping",
    ],
)
def test_malformed_allowlist_entries_are_reported(bad):
    assert ic.check_allowlist_entries([bad])


def test_valid_allowlist_entry_is_accepted():
    assert ic.check_allowlist_entries([entry(paths=["detections/*.yml"])]) == []


# -------- file handling ---------

def test_binary_and_missing_files_are_skipped(tmp_path):
    (tmp_path / "image.png").write_bytes(b"\x89PNG\0\0" + b"DET" b"OPS-12345")
    assert ic.read_text("image.png", str(tmp_path)) is None
    assert ic.read_text("missing.txt", str(tmp_path)) is None


def test_scanner_files_are_not_scanned():
    for name in ic.SELF_FILES:
        assert name not in FILES


def test_finding_reports_the_line_number():
    found = findings_for("line one\nline two\nsee " + "DET" + "OPS-123\n")
    assert [f.line for f in found if f.rule == "ticket-key"] == [3]
