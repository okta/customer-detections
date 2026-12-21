"""Scan every file in the repo for internal information that must not be published.

The repo is public, so internal ticket keys, internal hosts, Slack references, internal email aliases,
tenant identifiers and secrets must not reach it. CI cannot read PR descriptions or commit messages, so
those still rely on the PR template and review.

Each rule has a severity:
  error  fails CI unless an entry in tests/internal_info_allowlist.yml covers the match
  warn   shows as a pytest warning and does not fail CI (use for things that are usually fine but worth a look)

The checks are plain functions so that tests/test_internal_info_checks.py can prove each one fails on a
deliberately broken example.
"""

import dataclasses
import fnmatch
import ipaddress
import os
import re
import subprocess

import yaml

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(TESTS_DIR, ".."))
ALLOWLIST_FILE = os.path.join(TESTS_DIR, "internal_info_allowlist.yml")

# Files that quote the patterns on purpose, and files that are not content.
SELF_FILES = {
    "tests/internal_info_checks.py",
    "tests/test_internal_info_checks.py",
    "tests/internal_info_allowlist.yml",
}
MAX_FILE_BYTES = 5_000_000

ERROR = "error"
WARN = "warn"


@dataclasses.dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    severity: str
    text: str
    message: str

    def __str__(self):
        return f"{self.path}:{self.line} [{self.rule}] {self.message}: {self.text!r}"


# -------- email addresses ---------

# first.last@okta.com (optionally a trailing number) is an individual's own address, for example an author
# attribution, and is fine. Anything else at okta.com (service accounts, aliases, distribution lists) is not
# and must be listed in the allowlist. A first.last address built from a role word is not an individual.
PERSONAL_EMAIL_RE = re.compile(r"^[a-z][a-z'-]*\.[a-z][a-z'-]*\d{0,2}@okta\.com$", re.IGNORECASE)
ROLE_WORDS = {
    "abuse", "admin", "alerts", "dco", "help", "helpdesk", "incident", "it", "noreply", "oncall", "ops",
    "psirt", "security", "service", "soc", "support", "team", "tines", "watch",
}


def is_personal_okta_email(address):
    if not PERSONAL_EMAIL_RE.match(address):
        return False
    local = address.split("@", 1)[0].lower().rstrip("0123456789")
    return not any(part in ROLE_WORDS for part in local.split("."))


def _ignore_personal_email(match, path):
    return is_personal_okta_email(match.group(0))


# -------- IP addresses ---------

DOCUMENTATION_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]
QUERY_DIRS = ("detections/", "hunts/", "sigma/")


def _ignore_ip(match, path):
    """Ignore text that is not an IPv4 address (a version number such as 10.0.19045.4170), unspecified and
    loopback addresses, and the documentation ranges."""
    try:
        address = ipaddress.ip_address(match.group(0))
    except ValueError:
        return True
    if address.is_unspecified or address.is_loopback:
        return True
    return any(address in network for network in DOCUMENTATION_NETWORKS)


# -------- tenant URLs ---------

# Public Okta hosts. Any other <name>.okta.com style host is a tenant and may identify a real org.
PUBLIC_OKTA_HOSTS = {
    "www", "help", "sec", "developer", "support", "trust", "ok12static", "login", "status", "community",
    "devforum", "saml-doc", "oauth", "workflows", "integrate", "partners", "auth0", "events",
}
# A host label is a documentation placeholder when it is one of these names, or starts with "your" or "example"
# followed by a placeholder word (yourOktaDomain, your-org, example-tenant). A real name such as "yourbank" is not.
PLACEHOLDER_PREFIX_RE = re.compile(
    r"^(?:your|example)(?:$|[-_]|okta|org|organization|domain|tenant|company|subdomain|customer|name)"
)
PLACEHOLDER_NAMES = {
    "subdomain", "tenant", "tenantname", "domain", "company", "mycompany", "customer", "org", "orgname", "myorg",
    "acme", "yourorg",
}


def _ignore_tenant(match, path):
    label = match.group(1).lower()
    return (
        label in PUBLIC_OKTA_HOSTS
        or label in PLACEHOLDER_NAMES
        or PLACEHOLDER_PREFIX_RE.match(label) is not None
    )


@dataclasses.dataclass(frozen=True)
class Rule:
    name: str
    pattern: re.Pattern
    severity: str
    message: str
    ignore: object = None  # function(match, path) -> True to skip this match
    only_paths: tuple = ()  # when set, the rule applies only to files under these prefixes


def _rule(name, pattern, severity, message, ignore=None, only_paths=(), flags=0):
    return Rule(name, re.compile(pattern, flags), severity, message, ignore, only_paths)


RULES = (
    # ---- internal references (errors)
    _rule("ticket-key", r"\b(?:(?i:DETOPS|CDD|CDP|INCIDENT|PSREV|PSIRT|PSEC)|INC|OKTA|SEC|OPS|DCO)-\d{2,}\b", ERROR,
          "internal ticket key"),
    _rule("internal-host", r"\b(?:oktainc|oktawiki|atlassian\.net|atko-[a-z0-9-]+|atko\.(?:com|email))\b", ERROR,
          "internal host or org name", flags=re.IGNORECASE),
    _rule("slack-reference",
          r"(?:\bokta(?:\.enterprise)?\.slack\.com\b|\bslack\.com/archives\b|(?<![\w&/])#(?:dco|cd|sec|prodsec|odf|incident)-[a-z0-9-]+)",
          ERROR, "internal Slack reference", flags=re.IGNORECASE),
    _rule("internal-email", r"[A-Za-z0-9._%+'-]+@(?:okta\.com|atko\.email)\b", ERROR,
          "internal email address (individual first.last addresses are allowed; list others in the allowlist)",
          ignore=_ignore_personal_email),
    _rule("okta-object-id", r"\b(?:00[a-z]|0o[a-z])(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{17}\b", ERROR,
          "possible Okta object id (user, group or app)"),
    _rule("internal-tenant", r"(?:\bokta-on-okta\b|\bokta\.op\b|\bOoO\b)", ERROR, "internal tenant naming"),
    _rule("tenant-url", r"(?<![A-Za-z0-9.-])(?:https?://)?([A-Za-z0-9-]+)\.(?:okta|oktapreview|okta-emea|okta-gov)\.com\b", ERROR,
          "Okta tenant URL (use a placeholder such as {yourOktaDomain})", ignore=_ignore_tenant),
    # ---- secrets (errors)
    _rule("secret-aws-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", ERROR, "AWS access key id"),
    _rule("secret-slack-token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}", ERROR, "Slack token"),
    _rule("secret-slack-webhook", r"hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/\w+", ERROR,
          "Slack incoming webhook URL"),
    _rule("secret-github-token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b", ERROR,
          "GitHub token"),
    _rule("secret-private-key", r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----", ERROR, "private key"),
    _rule("secret-okta-api-token", r"\bSSWS\s+00[A-Za-z0-9_-]{30,}", ERROR, "Okta API token"),
    _rule("secret-google-api-key", r"\bAIza[0-9A-Za-z_-]{35}\b", ERROR, "Google API key"),
    _rule("secret-llm-api-key", r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{32,}\b", ERROR, "LLM provider API key"),
    # ---- tenant specific literals in queries. Other files (osquery checks, log field examples) legitimately
    # carry public indicator IPs and software version numbers, so they are not scanned for IPs.
    _rule("ip-address", r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.]*\d)", ERROR,
          "IP address in a query (queries must not carry tenant specific addresses)",
          ignore=_ignore_ip, only_paths=QUERY_DIRS),
    # ---- warnings
    _rule("cloud-storage-link",
          r"https?://[A-Za-z0-9.-]*(?:cloudfront\.net|s3[A-Za-z0-9.-]*\.amazonaws\.com|storage\.googleapis\.com|blob\.core\.windows\.net|appspot\.com|herokuapp\.com)\b",
          WARN, "link to a CDN or cloud storage host (confirm it is public and not an internal bucket)",
          flags=re.IGNORECASE),
    _rule("undefanged-abuse-host",
          r"\b(?:webhook\.site|[a-z0-9-]+\.ngrok(?:-free)?\.(?:io|app|dev)|pastebin\.com|transfer\.sh|[a-z0-9-]+\.trycloudflare\.com|requestbin\.[a-z]+|[a-z0-9-]+\.pipedream\.net|[a-z0-9]+\.oast(?:ify)?\.[a-z]+|[a-z0-9]+\.interact\.sh|discord(?:app)?\.com/api/webhooks)\b",
          WARN, "abuse infrastructure host that is not defanged (write webhook[.]site)", flags=re.IGNORECASE),
    _rule("internal-tooling-name", r"\b(?:snowflake|chronicle|secops|yara-?l|soar|terminus|bloodhound)\b", WARN,
          "internal tooling name (say 'your SIEM' or 'your security team' for customers)", flags=re.IGNORECASE),
)


# -------- the allowlist ---------

def load_allowlist(path=ALLOWLIST_FILE):
    """Entries from the allowlist file: rule, match (exact text, case-insensitive), optional paths (globs), reason."""
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    return list(data.get("allow") or [])


def check_allowlist_entries(entries):
    """Problems with the allowlist itself: every entry names a known rule, the text to allow, and a reason."""
    problems = []
    known = {rule.name for rule in RULES}
    for number, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            problems.append(f"entry {number} must be a mapping")
            continue
        if entry.get("rule") not in known:
            problems.append(f"entry {number}: unknown rule {entry.get('rule')!r}")
        if not isinstance(entry.get("match"), str) or not entry["match"].strip():
            problems.append(f"entry {number}: 'match' must be the exact text to allow")
        if not isinstance(entry.get("reason"), str) or len(entry["reason"].strip()) < 10:
            problems.append(f"entry {number}: 'reason' must explain why this is safe to publish")
        paths = entry.get("paths", [])
        if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            problems.append(f"entry {number}: 'paths' must be a list of globs")
    return problems


def entry_applies(entry, finding):
    if entry.get("rule") != finding.rule:
        return False
    if str(entry.get("match", "")).lower() != finding.text.lower():
        return False
    paths = entry.get("paths") or []
    return not paths or any(fnmatch.fnmatch(finding.path, pattern) for pattern in paths)


# -------- scanning ---------

def scan_text(path, text, rules=RULES):
    """All findings in one file's text, before the allowlist is applied."""
    findings = []
    seen = set()
    for rule in rules:
        if rule.only_paths and not path.startswith(rule.only_paths):
            continue
        for match in rule.pattern.finditer(text):
            if rule.ignore and rule.ignore(match, path):
                continue
            line = text.count("\n", 0, match.start()) + 1
            key = (rule.name, line, match.group(0))
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(path, line, rule.name, rule.severity, match.group(0), rule.message))
    return findings


def repo_files(root=REPO_ROOT):
    """Tracked files, plus new files that are not ignored, so a contributor sees problems before git add."""
    try:
        output = subprocess.run(
            ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
            cwd=root, check=True, capture_output=True,
        ).stdout.decode("utf-8", "replace")
        names = [name for name in output.split("\0") if name]
    except (OSError, subprocess.CalledProcessError):
        names = []
        for folder, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d != ".git"]
            names.extend(os.path.relpath(os.path.join(folder, f), root) for f in files)
    return sorted(n.replace(os.sep, "/") for n in names if n.replace(os.sep, "/") not in SELF_FILES)


def read_text(path, root=REPO_ROOT):
    """File text, or None for binary, oversized or missing files."""
    full = os.path.join(root, path)
    try:
        if os.path.getsize(full) > MAX_FILE_BYTES:
            return None
        with open(full, "rb") as f:
            raw = f.read()
    except OSError:
        return None
    if b"\0" in raw:
        return None
    return raw.decode("utf-8", "replace")


def scan_file(path, root=REPO_ROOT):
    text = read_text(path, root)
    return [] if text is None else scan_text(path, text)


def apply_allowlist(findings, entries):
    """Split findings into (reported, used_entry_indexes). Allowed findings are dropped."""
    reported = []
    used = set()
    for finding in findings:
        allowed = False
        for index, entry in enumerate(entries):
            if entry_applies(entry, finding):
                used.add(index)
                allowed = True
        if not allowed:
            reported.append(finding)
    return reported, used
