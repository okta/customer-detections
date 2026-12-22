"""Schema and metadata checks for detection and hunt files.

Each check takes the parsed YAML (and sometimes the file path) and returns a list of
problems. An empty list means the check passed. The checks are plain functions so that
tests/test_schema_checks.py can prove that each one fails on a deliberately broken file.
"""

import datetime
import functools
import os
import re
import subprocess

import yaml

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(TESTS_DIR, ".."))
MITRE_FILE = os.path.join(TESTS_DIR, "mitre_attack.yml")
EVENT_TYPES_FILE = os.path.join(TESTS_DIR, "okta_event_types.txt")
LOG_FIELDS_FILE = os.path.join(TESTS_DIR, "okta_log_fields.txt")

ID_RE = re.compile(r"^[0-9a-f]{32}$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TECHNIQUE_RE = re.compile(r"^(T\d{4}(?:\.\d{3})?): (\S.*)$")
FILE_NAME_RE = re.compile(r"^[a-z0-9_]+\.yml$")


def load_mitre():
    with open(MITRE_FILE, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


@functools.lru_cache(maxsize=1)
def load_event_types():
    """The Okta event types from tests/okta_event_types.txt, as a frozenset."""
    with open(EVENT_TYPES_FILE, "r", encoding="utf-8") as f:
        lines = (line.strip() for line in f)
        return frozenset(line for line in lines if line and not line.startswith("#"))


@functools.lru_cache(maxsize=1)
def load_log_fields():
    """The System Log field names from tests/okta_log_fields.txt, as a frozenset. A name ending in .* is an open map."""
    with open(LOG_FIELDS_FILE, "r", encoding="utf-8") as f:
        lines = (line.strip() for line in f)
        return frozenset(line for line in lines if line and not line.startswith("#"))


def field_problem(field, known):
    """Why a System Log filter field name is not a documented LogEvent field, or None when it is."""
    if field in known:
        return None
    parts = field.split(".")
    if any(not part for part in parts):
        return f"{field!r} has an empty path segment (leading, trailing or doubled dot)"
    if any(part.isdigit() for part in parts):
        return (
            f"{field!r} indexes an array; the System Log filter has no array index, "
            f"write the field without it (for example target.displayName)"
        )
    for end in range(1, len(parts)):
        if ".".join(parts[:end]) + ".*" in known:
            return None
    return f"{field!r} is not a documented System Log field (check the LogEvent object in the Okta Management API)"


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



# -------- System Log filter, Datadog variant, explanation ---------

FILTER_OPERATORS = {"eq", "ne", "sw", "ew", "co", "gt", "ge", "lt", "le"}
FILTER_LOGIC = {"and", "or", "not"}
# Only numbers, true, false and null may be written without quotes.
BARE_VALUE_RE = re.compile(r"^(?:-?\d+(?:\.\d+)?|true|false|null)$", re.IGNORECASE)
# The System Log API rejects the contains operator on these fields.
NO_CONTAINS_FIELDS = {"debugContext.debugData.url", "debugContext.debugData.requestUri"}

_TOKEN_RE = re.compile(r'''\s*(?:(?P<string>"(?:[^"\\]|\\.)*")|(?P<paren>[()])|(?P<word>[A-Za-z0-9_.\-@]+))''')


class FilterError(Exception):
    pass


def _tokenize(text):
    """Split a filter into (kind, value) tokens. Raises FilterError on a stray character."""
    tokens = []
    pos = 0
    length = len(text)
    while pos < length:
        if text[pos:].strip() == "":
            break
        match = _TOKEN_RE.match(text, pos)
        if not match:
            bad = text[pos:].lstrip()[0]
            if bad == "#":
                raise FilterError(
                    "inline # found; a # starts a comment in YAML and is not valid in a System Log filter "
                    "(a # is only fine inside a quoted value)"
                )
            if bad == '"':
                raise FilterError("unterminated quote")
            if bad in ",[]":
                raise FilterError(
                    f"unexpected character {bad!r}; the filter language has no lists (no in [..]), "
                    "repeat the condition joined with or"
                )
            raise FilterError(f"unexpected character {bad!r}")
        kind = match.lastgroup
        tokens.append((kind, match.group(kind)))
        pos = match.end()
    return tokens


class _FilterParser:
    """Recursive descent parser for the System Log filter language.

    expression := term (or term)*; term := factor (and factor)*; factor := not factor | ( expression ) | comparison
    comparison := attribute operator value | attribute pr
    """

    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0
        self.comparisons = []

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else (None, None)

    def take(self):
        token = self.peek()
        self.pos += 1
        return token

    def is_word(self, token, values):
        return token[0] == "word" and token[1].lower() in values

    def parse(self):
        if not self.tokens:
            raise FilterError("the filter is empty")
        self.expression()
        kind, value = self.peek()
        if kind is not None:
            if value == ")":
                raise FilterError("unbalanced parentheses: extra )")
            raise FilterError(f"unexpected {value!r}; expected and, or or the end of the filter")
        return self.comparisons

    def expression(self):
        self.term()
        while self.is_word(self.peek(), {"or"}):
            self.take()
            self.term()

    def term(self):
        self.factor()
        while self.is_word(self.peek(), {"and"}):
            self.take()
            self.factor()

    def factor(self):
        kind, value = self.peek()
        if kind is None:
            raise FilterError("the filter ends where a condition is expected")
        if self.is_word((kind, value), {"not"}):
            self.take()
            return self.factor()
        if value == "(" and kind == "paren":
            self.take()
            self.expression()
            if self.peek() != ("paren", ")"):
                raise FilterError("unbalanced parentheses: missing )")
            self.take()
            return None
        self.comparison()

    def comparison(self):
        kind, attribute = self.take()
        if kind != "word" or attribute.lower() in FILTER_LOGIC | FILTER_OPERATORS | {"pr"}:
            raise FilterError(f"expected a field name, found {attribute!r}")
        kind, operator = self.take()
        if kind is None:
            raise FilterError(f"{attribute} has no operator")
        operator = operator.lower() if kind == "word" else operator
        if kind == "word" and operator == "pr":
            self.comparisons.append((attribute, "pr", None))
            return
        if kind != "word" or operator not in FILTER_OPERATORS:
            raise FilterError(
                f"{operator!r} after {attribute} is not an operator "
                f"(use one of {', '.join(sorted(FILTER_OPERATORS))}, pr)"
            )
        kind, value = self.take()
        if kind is None:
            raise FilterError(f"{attribute} {operator} has no value")
        if kind == "paren" or (kind == "word" and value.lower() in FILTER_LOGIC):
            raise FilterError(f"{attribute} {operator} has no value (found {value!r})")
        if kind == "string":
            value = value[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        elif not BARE_VALUE_RE.match(value):
            raise FilterError(f"the value {value!r} for {attribute} {operator} must be in double quotes")
        self.comparisons.append((attribute, operator, value))


def parse_filter(text):
    """Return the (field, operator, value) comparisons in a System Log filter. Raises FilterError."""
    return _FilterParser(_tokenize(text)).parse()


def _event_type_problem(operator, value, known):
    if operator in ("eq", "ne"):
        if value not in known:
            return f"{value!r} is not an Okta event type"
    elif operator == "sw":
        if not any(name.startswith(value) for name in known):
            return f"no Okta event type starts with {value!r}"
    elif operator == "ew":
        if not any(name.endswith(value) for name in known):
            return f"no Okta event type ends with {value!r}"
    elif operator == "co":
        if not any(value in name for name in known):
            return f"no Okta event type contains {value!r}"
    return None


def _oie_filter(data):
    """The OIE filter text, or None when the file has none."""
    systemlog = (data.get("detection") or {}).get("okta_systemlog")
    if not isinstance(systemlog, dict) or "OIE" not in systemlog:
        return None
    return systemlog["OIE"]


def check_system_log_filter(data, path=None, event_types=None, log_fields=None):
    text = _oie_filter(data)
    if text is None:
        return []
    if not isinstance(text, str) or not text.strip():
        return ["detection.okta_systemlog.OIE must be a non-empty System Log filter string"]
    try:
        comparisons = parse_filter(text)
    except FilterError as error:
        return [f"detection.okta_systemlog.OIE is not a valid System Log filter: {error}"]
    known = event_types if event_types is not None else load_event_types()
    fields = log_fields if log_fields is not None else load_log_fields()
    problems = []
    reported_fields = set()
    for field, operator, value in comparisons:
        problem = field_problem(field, fields) if field not in reported_fields else None
        reported_fields.add(field)
        if problem:
            problems.append(f"detection.okta_systemlog.OIE field {problem}")
        if field == "eventType" and value is not None:
            problem = _event_type_problem(operator, value, known)
            if problem:
                problems.append(
                    f"eventType {operator} {value!r}: {problem}. Check the name in the Okta event types catalog "
                    "(https://developer.okta.com/docs/reference/api/event-types/); if it is new, add it to "
                    "tests/okta_event_types.txt"
                )
        if operator == "co" and field in NO_CONTAINS_FIELDS:
            problems.append(f"{field} does not support the co operator in the System Log API; use eq, sw or ew")
    return problems


def _datadog_query(data):
    detection = data.get("detection") or {}
    systemlog = detection.get("okta_systemlog")
    if isinstance(systemlog, dict) and "datadog" in systemlog:
        return systemlog["datadog"]
    return detection.get("datadog")


def _name_pattern(name):
    return re.compile("^" + ".*".join(re.escape(part) for part in name.split("*")) + "$")


def _datadog_values(text, attribute):
    """(value, excluded) pairs for @attribute in a Datadog query.

    Handles a single value, a quoted value and a parenthesized group such as @evt.name:(a OR b).
    A term with a leading - is an exclusion.
    """
    values = []
    for match in re.finditer(r"(?P<neg>-?)@" + re.escape(attribute) + r":(?P<value>\([^)]*\)|[^\s()]+)", text):
        raw = match.group("value")
        if raw.startswith("("):
            parts = [part for part in re.split(r"\s+", raw.strip("()")) if part.upper() not in ("OR", "AND", "")]
        else:
            parts = [raw]
        for part in parts:
            values.append((part.strip('"'), bool(match.group("neg"))))
    return values


def check_datadog_variant(data, path=None, event_types=None):
    """The Datadog query follows the convention and matches the System Log filter."""
    text = _datadog_query(data)
    if text is None:
        return []
    if not isinstance(text, str) or not text.strip():
        return ["the Datadog query must be a non-empty string"]
    known = event_types if event_types is not None else load_event_types()
    problems = []
    if not re.search(r"(?<![^\s(])source:okta(?![^\s)])", text):
        problems.append("the Datadog query must include source:okta")
    names = _datadog_values(text, "evt.name")
    for name, _excluded in names:
        pattern = _name_pattern(name)
        if not any(pattern.match(known_name) for known_name in known):
            problems.append(f"@evt.name:{name} does not match any Okta event type")
    included = [name for name, excluded in names if not excluded]

    filter_text = _oie_filter(data)
    comparisons = []
    if isinstance(filter_text, str):
        try:
            comparisons = parse_filter(filter_text)
        except FilterError:
            comparisons = []  # reported by the System Log filter check
    outcomes = {value.upper() for value, excluded in _datadog_values(text, "evt.outcome") if not excluded}
    for field, operator, value in comparisons:
        if field == "eventType" and operator in ("eq", "sw", "co") and value is not None:
            if operator == "eq":
                covered = any(_name_pattern(name).match(value) for name in included)
            elif operator == "sw":
                covered = any(name.startswith(value) for name in included)
            else:
                covered = any(value in name for name in included)
            if not covered:
                problems.append(
                    f"the System Log filter has eventType {operator} {value!r} but the Datadog query has no matching @evt.name"
                )
        if field == "outcome.result" and operator == "eq" and value is not None:
            if value.upper() not in outcomes:
                problems.append(
                    f"the System Log filter has outcome.result eq {value!r} but the Datadog query has no @evt.outcome:{value}"
                )
    return problems


def check_variant_explanation(data, path=None):
    """A splunk or datadog variant needs an explanation of how it relates to the System Log filter."""
    detection = data.get("detection") or {}
    has_variant = (
        "splunk" in detection
        or "datadog" in detection
        or (isinstance(detection.get("okta_systemlog"), dict) and "datadog" in detection["okta_systemlog"])
    )
    if not has_variant:
        return []
    explanation = detection.get("explanation")
    if not isinstance(explanation, str) or not explanation.strip():
        return ["detection.explanation is required when a splunk or datadog variant is given"]
    return []

# Per-file checks, run on every detection and hunt.
FILE_CHECKS = {
    "id_format": check_id_format,
    "dates": check_dates,
    "prevention": check_prevention,
    "false_positives": check_false_positives,
    "references": check_references,
    "file_name": check_file_name,
    "author": check_author,
    "system_log_filter": check_system_log_filter,
    "datadog_variant": check_datadog_variant,
    "variant_explanation": check_variant_explanation,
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
