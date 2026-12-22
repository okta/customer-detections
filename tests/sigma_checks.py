"""Checks for Sigma twins and for the pairing of each Sigma twin with its System Log detection or hunt.

Every detection or hunt is a System Log file (detections/ or hunts/) plus a Sigma twin with the same file name
(sigma/detections/ or sigma/hunts/). A Sigma file holds one rule, or a base rule followed by a correlation rule
in a second YAML document.

Each check takes parsed YAML and returns a list of problems; an empty list means the check passed. The checks
are plain functions so that tests/test_sigma_checks.py can prove each one fails on a deliberately broken file.
Only PyYAML is needed; the checks follow the Sigma specification but do not replace running `sigma check`.
"""

import datetime
import functools
import os
import re

import yaml

import schema_checks

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(TESTS_DIR, ".."))

# Where a Sigma twin lives, per System Log folder. Change here if the repo owners pick another layout.
TWIN_DIRS = {"detections": "sigma/detections", "hunts": "sigma/hunts"}
SIGMA_DIR = "sigma"

# Warn about a new detection or hunt that has no Sigma twin. Set to True to fail instead, once existing files
# have twins and contributors know about the rule.
REQUIRE_TWIN_FOR_NEW_FILES = False

UUID4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
# A System Log id that is a UUID v4 without dashes. Older System Log ids are not, and keep their id.
LOG_UUID4_RE = re.compile(r"^[0-9a-f]{8}[0-9a-f]{4}4[0-9a-f]{3}[89ab][0-9a-f]{3}[0-9a-f]{12}$")
FILE_NAME_RE = re.compile(r"^[a-z0-9_]{10,70}\.yml$")
TAG_RE = re.compile(r"^[a-z0-9_.-]+$")
# ATT&CK tactics use underscores (attack.initial_access); techniques, groups, software and mitigations use ids
ATTACK_TAG_RE = re.compile(r"^attack\.([a-z_]+|t\d{4}(\.\d{3})?|[gsm]\d{4})$")
NAME_RE = re.compile(r"^[a-z0-9_]+$")
TIMESPAN_RE = re.compile(r"^\d+[smhdwMy]$")

LEVELS = {"informational", "low", "medium", "high", "critical"}
STATUSES = {"stable", "test", "experimental", "deprecated", "unsupported"}
CORRELATION_TYPES = {
    "event_count", "value_count", "temporal", "temporal_ordered",
    "value_sum", "value_avg", "value_percentile", "value_median",
}
CONDITION_OPERATORS = {"gt", "gte", "lt", "lte", "eq"}
CONDITION_KEYWORDS = {"and", "or", "not", "of", "them", "all"}

# Sigma field modifier to System Log filter operator
MODIFIER_TO_OPERATOR = {"": "eq", "startswith": "sw", "endswith": "ew", "contains": "co"}
# Modifiers that change how several values combine or how case is handled, not what is matched
NEUTRAL_MODIFIERS = {"all", "cased"}


class SigmaFileError(Exception):
    """The file is not valid YAML or holds something that is not a Sigma document."""


# -------- loading ---------

@functools.lru_cache(maxsize=None)
def load_documents(path):
    """The YAML documents of a Sigma file, as a list of dicts. Cached, so treat the result as read only."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            documents = [d for d in yaml.safe_load_all(f) if d is not None]
    except (yaml.YAMLError, UnicodeDecodeError) as error:
        raise SigmaFileError(f"cannot parse {path}: {error}") from error
    if not documents:
        raise SigmaFileError(f"{path} holds no Sigma document")
    for document in documents:
        if not isinstance(document, dict):
            raise SigmaFileError(f"{path} has a YAML document that is not a mapping")
    return documents


def kind(document):
    if "correlation" in document:
        return "correlation"
    if "logsource" in document or "detection" in document:
        return "rule"
    return "unknown"


def looks_like_sigma(text):
    """True for text that is a Sigma rule: a top-level logsource or correlation block."""
    return bool(re.search(r"^(?:logsource|correlation):", text, re.M))


def _label(index, document):
    title = document.get("title") if isinstance(document, dict) else None
    return f"document {index + 1}" + (f" ({title})" if isinstance(title, str) and title else "")


# -------- file level ---------

def check_file_name(documents, path):
    name = os.path.basename(path)
    if not FILE_NAME_RE.match(name):
        return [f"file name {name!r} must be 10 to 70 lowercase letters, digits and underscores, ending in .yml"]
    return []


def check_required_fields(documents, path=None):
    problems = []
    for index, document in enumerate(documents):
        label = _label(index, document)
        document_kind = kind(document)
        if document_kind == "unknown":
            problems.append(f"{label} is neither a rule (logsource and detection) nor a correlation")
            continue
        required = ["title", "id", "correlation"] if document_kind == "correlation" else ["title", "id", "logsource", "detection"]
        for field in required:
            if field not in document or document[field] in (None, "", [], {}):
                problems.append(f"{label} is missing {field}")
        title = document.get("title")
        if isinstance(title, str) and len(title) > 256:
            problems.append(f"{label} title is longer than 256 characters")
    return problems


def check_recommended_fields(documents, path=None):
    """Fields Sigma recommends; a missing one is reported as a warning."""
    problems = []
    for index, document in enumerate(documents):
        label = _label(index, document)
        fields = ["description", "author", "date", "level", "falsepositives", "references", "status"]
        if kind(document) == "rule":
            fields += ["tags"]
        for field in fields:
            if field not in document:
                problems.append(f"{label} has no {field}")
    return problems


def check_ids(documents, path=None):
    problems = []
    seen = {}
    for index, document in enumerate(documents):
        value = document.get("id")
        if value is None:
            continue  # reported by check_required_fields
        label = _label(index, document)
        if not isinstance(value, str) or not UUID4_RE.match(value):
            problems.append(f"{label} id {value!r} must be a lowercase UUID v4 with dashes")
        elif value in seen:
            problems.append(f"{label} repeats the id of document {seen[value] + 1}")
        else:
            seen[value] = index
    names = {}
    for index, document in enumerate(documents):
        name = document.get("name")
        if name is None:
            continue
        label = _label(index, document)
        if not isinstance(name, str) or not NAME_RE.match(name):
            problems.append(f"{label} name {name!r} must be lowercase letters, digits and underscores")
        elif name in names:
            problems.append(f"{label} repeats the name of document {names[name] + 1}")
        else:
            names[name] = index
    return problems


def check_status_and_level(documents, path=None):
    problems = []
    for index, document in enumerate(documents):
        label = _label(index, document)
        if "status" in document and document["status"] not in STATUSES:
            problems.append(f"{label} status {document['status']!r} must be one of {sorted(STATUSES)}")
        if "level" in document and document["level"] not in LEVELS:
            problems.append(f"{label} level {document['level']!r} must be one of {sorted(LEVELS)}")
    return problems


def _as_date(value):
    if isinstance(value, datetime.datetime):
        return None
    if isinstance(value, datetime.date):
        return value
    if isinstance(value, str):
        try:
            return datetime.date.fromisoformat(value)
        except ValueError:
            return None
    return None


def check_dates(documents, path=None):
    problems = []
    for index, document in enumerate(documents):
        label = _label(index, document)
        parsed = {}
        for field in ("date", "modified"):
            if field not in document:
                continue
            value = _as_date(document[field])
            if value is None:
                problems.append(f"{label} {field} {document[field]!r} must be a date written YYYY-MM-DD")
            else:
                parsed[field] = value
        if len(parsed) == 2 and parsed["modified"] < parsed["date"]:
            problems.append(f"{label} modified {parsed['modified']} is before date {parsed['date']}")
        today = datetime.datetime.now(datetime.timezone.utc).date()
        for field, value in parsed.items():
            if value > today + datetime.timedelta(days=1):  # a day of slack for contributors ahead of UTC
                problems.append(f"{label} {field} {value} is in the future")
    return problems


def check_tags(documents, path=None):
    problems = []
    for index, document in enumerate(documents):
        if "tags" not in document:
            continue
        label = _label(index, document)
        tags = document["tags"]
        if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            problems.append(f"{label} tags must be a list of strings")
            continue
        for tag in tags:
            if not TAG_RE.match(tag):
                problems.append(f"{label} tag {tag!r} may only hold lowercase letters, digits, underscores, dots and dashes")
            elif tag.startswith("attack.") and not ATTACK_TAG_RE.match(tag):
                problems.append(f"{label} tag {tag!r} is not an ATT&CK tactic or technique tag")
    return problems


# -------- rule documents ---------

def check_logsource(documents, path=None):
    problems = []
    for index, document in enumerate(documents):
        if kind(document) != "rule":
            continue
        logsource = document.get("logsource")
        if not isinstance(logsource, dict):
            continue  # reported by check_required_fields when missing
        label = _label(index, document)
        for field in ("product", "service"):
            if logsource.get(field) != "okta":
                problems.append(f"{label} logsource.{field} must be okta (found {logsource.get(field)!r})")
    return problems


def _search_identifiers(detection):
    return {key for key in detection if key not in ("condition", "timeframe")}


def _condition_words(condition):
    words = set(re.findall(r"[A-Za-z_][\w*]*|\d+", condition)) - CONDITION_KEYWORDS
    return {word for word in words if not word.isdigit()}  # 1 of, 2 of and so on


def check_detection(documents, path=None):
    problems = []
    for index, document in enumerate(documents):
        if kind(document) != "rule":
            continue
        label = _label(index, document)
        detection = document.get("detection")
        if not isinstance(detection, dict):
            problems.append(f"{label} detection must be a mapping")
            continue
        identifiers = _search_identifiers(detection)
        if not identifiers:
            problems.append(f"{label} detection defines no search identifier")
        for name in sorted(identifiers):
            if detection[name] in (None, "", [], {}):
                problems.append(f"{label} search identifier {name} is empty")
            elif any(not isinstance(item, dict) for item in (detection[name] if isinstance(detection[name], list) else [detection[name]])):
                problems.append(
                    f"{label} search identifier {name} must match on fields; keyword lists cannot be written as a System Log filter"
                )
        conditions = detection.get("condition")
        if isinstance(conditions, str):
            conditions = [conditions]
        if not isinstance(conditions, list) or not conditions or not all(isinstance(c, str) and c.strip() for c in conditions):
            problems.append(f"{label} detection.condition must be a non-empty string or list of strings")
            continue
        for condition in conditions:
            if "|" in condition:
                problems.append(
                    f"{label} condition {condition!r} uses a pipe aggregation; use a correlation document instead"
                )
                continue
            for word in sorted(_condition_words(condition)):
                if "*" in word:
                    pattern = re.compile("^" + ".*".join(re.escape(p) for p in word.split("*")) + "$")
                    if not any(pattern.match(i) for i in identifiers):
                        problems.append(f"{label} condition pattern {word} matches no search identifier")
                elif word not in identifiers:
                    problems.append(f"{label} condition uses {word}, which is not a search identifier")
    return problems


def _selection_items(value):
    """(field, values) pairs inside one search identifier, which is a mapping or a list of mappings."""
    maps = value if isinstance(value, list) else [value]
    for item in maps:
        if isinstance(item, dict):
            for field, values in item.items():
                yield field, values if isinstance(values, list) else [values]


def sigma_event_types(documents):
    """Event type matches in the rules as a set of (operator, value), with operators as in System Log filters."""
    found = set()
    for document in documents:
        detection = document.get("detection") if kind(document) == "rule" else None
        if not isinstance(detection, dict):
            continue
        for name in _search_identifiers(detection):
            for field, values in _selection_items(detection[name]):
                base, *modifiers = field.split("|")
                if base != "eventType":
                    continue
                modifiers = [m for m in modifiers if m not in NEUTRAL_MODIFIERS]
                modifier = modifiers[0] if modifiers else ""
                operator = MODIFIER_TO_OPERATOR.get(modifier, f"|{modifier}") if len(modifiers) <= 1 else f"|{'|'.join(modifiers)}"
                found.update((operator, str(value)) for value in values if value is not None)
    return found


def check_field_names(documents, path=None, log_fields=None):
    """Each field a rule matches on is a documented System Log field."""
    known = log_fields if log_fields is not None else schema_checks.load_log_fields()
    problems = []
    for index, document in enumerate(documents):
        detection = document.get("detection") if kind(document) == "rule" else None
        if not isinstance(detection, dict):
            continue
        seen = set()
        for name in _search_identifiers(detection):
            for field, _values in _selection_items(detection[name]):
                if not isinstance(field, str):
                    continue
                base = field.split("|")[0]
                if base in seen:
                    continue
                seen.add(base)
                problem = schema_checks.field_problem(base, known)
                if problem:
                    problems.append(f"{_label(index, document)} field {problem}")
    for index, document in enumerate(documents):
        correlation = document.get("correlation") if kind(document) == "correlation" else None
        group_by = correlation.get("group-by") if isinstance(correlation, dict) else None
        for field in dict.fromkeys(group_by if isinstance(group_by, list) else []):
            problem = isinstance(field, str) and schema_checks.field_problem(field, known)
            if problem:
                problems.append(f"{_label(index, document)} group-by {problem}")
    return problems


def check_event_types(documents, path=None, event_types=None):
    """Each eventType value names an Okta event type (or a prefix, suffix or fragment of one)."""
    known = event_types if event_types is not None else schema_checks.load_event_types()
    problems = []
    for operator, value in sorted(sigma_event_types(documents)):
        if operator.startswith("|"):
            problems.append(f"eventType{operator} is not supported; use eventType, |startswith, |endswith or |contains")
            continue
        problem = schema_checks._event_type_problem(operator, value, known)
        if problem:
            problems.append(f"eventType {operator} {value!r}: {problem}")
    for index, document in enumerate(documents):
        if kind(document) == "rule" and not sigma_event_types([document]):
            problems.append(f"{_label(index, document)} does not match on eventType")
    return problems


# -------- correlation documents ---------

def _rule_references(documents):
    """The names and ids a correlation can reference inside this file."""
    refs = set()
    for document in documents:
        if kind(document) == "rule":
            refs.update(str(document[f]) for f in ("id", "name") if document.get(f))
    return refs


def check_correlation(documents, path=None, known_references=None):
    """known_references: names and ids of rules in other Sigma files, which a correlation may also reference."""
    problems = []
    refs = _rule_references(documents) | set(known_references or ())
    for index, document in enumerate(documents):
        if kind(document) != "correlation":
            continue
        label = _label(index, document)
        correlation = document.get("correlation")
        if not isinstance(correlation, dict):
            problems.append(f"{label} correlation must be a mapping")
            continue
        correlation_type = correlation.get("type")
        if correlation_type not in CORRELATION_TYPES:
            problems.append(f"{label} correlation.type {correlation_type!r} must be one of {sorted(CORRELATION_TYPES)}")
        rules = correlation.get("rules")
        if not isinstance(rules, list) or not rules:
            problems.append(f"{label} correlation.rules must list the rules it correlates")
        else:
            for rule in rules:
                if str(rule) not in refs:
                    problems.append(f"{label} correlation.rules refers to {rule!r}, which is not the name or id of a rule in the Sigma files")
        timespan = correlation.get("timespan")
        if not isinstance(timespan, str) or not TIMESPAN_RE.match(timespan):
            problems.append(f"{label} correlation.timespan {timespan!r} must be a number and a unit such as 30m, 6h or 1d")
        group_by = correlation.get("group-by")
        if group_by is not None and not (isinstance(group_by, list) and group_by and all(isinstance(g, str) for g in group_by)):
            problems.append(f"{label} correlation.group-by must be a list of field names")
        if correlation_type in ("event_count", "value_count") or (correlation_type or "").startswith("value_"):
            condition = correlation.get("condition")
            if not isinstance(condition, dict):
                problems.append(f"{label} correlation.condition must be a mapping such as gte: 3")
            else:
                operators = set(condition) & CONDITION_OPERATORS
                if len(operators) != 1:
                    problems.append(f"{label} correlation.condition needs exactly one of {sorted(CONDITION_OPERATORS)}")
                elif not isinstance(condition[next(iter(operators))], int) or isinstance(condition[next(iter(operators))], bool):
                    problems.append(f"{label} correlation.condition value must be a whole number")
                if correlation_type != "event_count" and not condition.get("field"):
                    problems.append(f"{label} correlation.condition.field is required for {correlation_type}")
                if correlation_type == "value_percentile":
                    percentile = condition.get("percentile")
                    if not isinstance(percentile, int) or isinstance(percentile, bool) or not 0 <= percentile <= 100:
                        problems.append(f"{label} correlation.condition.percentile must be a whole number from 0 to 100")
        elif correlation_type in ("temporal", "temporal_ordered") and "condition" in correlation:
            condition = correlation["condition"]
            operators = set(condition) & CONDITION_OPERATORS if isinstance(condition, dict) else set()
            if len(operators) != 1:
                problems.append(f"{label} correlation.condition, when given, needs exactly one of {sorted(CONDITION_OPERATORS)}")
            else:
                value = condition[next(iter(operators))]
                if not isinstance(value, int) or isinstance(value, bool):
                    problems.append(f"{label} correlation.condition value must be a whole number")
    return problems


def check_correlation_group_by(documents, path=None):
    """Correlating without group-by correlates across every actor; Sigma allows it, so this is only a warning."""
    problems = []
    for index, document in enumerate(documents):
        correlation = document.get("correlation") if kind(document) == "correlation" else None
        if isinstance(correlation, dict) and "group-by" not in correlation:
            problems.append(f"{_label(index, document)} correlates without group-by (it applies across all actors)")
    return problems


WORDING_RE = re.compile(r"^\s*(?:detects?\s+(?:when|if)\b|this rule\b)", re.I)
OF_THEM_RE = re.compile(r"\b(?:1|all|\d+)\s+of\s+them\b")


def check_wording(documents, path=None):
    """Sigma asks for short titles and descriptions that do not start 'Detects when', 'Detects if' or 'This rule'."""
    problems = []
    for index, document in enumerate(documents):
        label = _label(index, document)
        for field in ("title", "description"):
            value = document.get(field)
            if isinstance(value, str) and WORDING_RE.match(value):
                problems.append(f"{label} {field} should not start with 'Detects when', 'Detects if' or 'This rule'")
    return problems


def check_of_them(documents, path=None):
    """'1 of them' and 'all of them' are not accepted in rules shared with the Sigma community; name the pattern."""
    problems = []
    for index, document in enumerate(documents):
        detection = document.get("detection") if kind(document) == "rule" else None
        conditions = detection.get("condition") if isinstance(detection, dict) else None
        for condition in [conditions] if isinstance(conditions, str) else (conditions or []):
            if isinstance(condition, str) and OF_THEM_RE.search(condition):
                problems.append(f"{_label(index, document)} condition {condition!r} uses 'of them'; use a pattern such as 'selection_*'")
    return problems


FILE_CHECKS = {
    "file_name": check_file_name,
    "required_fields": check_required_fields,
    "ids": check_ids,
    "status_and_level": check_status_and_level,
    "dates": check_dates,
    "tags": check_tags,
    "logsource": check_logsource,
    "detection": check_detection,
    "event_types": check_event_types,
    "field_names": check_field_names,
    "correlation": check_correlation,
}

WARNING_CHECKS = {
    "recommended_fields": check_recommended_fields,
    "correlation_group_by": check_correlation_group_by,
    "wording": check_wording,
    "of_them": check_of_them,
}


# -------- the pair: Sigma twin and System Log file ---------

def system_log_event_types(data):
    """Event type matches in the System Log filter as a set of (operator, value)."""
    text = schema_checks._oie_filter(data)
    if not isinstance(text, str):
        return set()
    try:
        comparisons = schema_checks.parse_filter(text)
    except schema_checks.FilterError:
        return set()  # reported by the System Log filter check
    return {(operator, value) for field, operator, value in comparisons if field == "eventType" and value is not None}


def check_pair(documents, data, sigma_path=None, system_log_path=None):
    """Errors where the Sigma twin and the System Log file disagree on id or event types.

    A System Log id that is a UUID v4 is shared with the twin. A legacy id that is not one is left alone.

    Event types are compared as the set of every eventType match in the rules, so a negated eventType (a filter
    identifier used with "not", or ne in the filter) is not told apart from a positive one.
    """
    problems = []
    first = documents[0]
    sigma_id = first.get("id")
    log_id = data.get("id")
    if isinstance(sigma_id, str) and isinstance(log_id, str):
        # Legacy System Log ids (not UUID v4) are kept so existing integrations do not break; their twin has its
        # own UUID v4 (checked with the other Sigma ids). A System Log id that is a UUID v4 is shared with the twin.
        if LOG_UUID4_RE.match(log_id) and sigma_id.replace("-", "") != log_id:
            problems.append(
                f"id differs: the Sigma id {sigma_id} is {sigma_id.replace('-', '')} without dashes, "
                f"the System Log id is {log_id}. When the System Log id is a UUID v4 it must be the id of the "
                f"first Sigma document without dashes"
            )
    else:
        problems.append("both files need an id")
    sigma_types = sigma_event_types(documents)
    log_types = system_log_event_types(data)
    if sigma_types != log_types:
        only_sigma = sorted(sigma_types - log_types)
        only_log = sorted(log_types - sigma_types)
        problems.append(f"event types differ: only in the Sigma twin {only_sigma}, only in the System Log file {only_log}")
    return problems


def new_system_log_id_problem(data):
    """A System Log file added in this change needs a UUID v4 id (shared with its twin); only legacy files keep others."""
    log_id = data.get("id")
    if isinstance(log_id, str) and LOG_UUID4_RE.match(log_id):
        return None
    return f"id {log_id!r} is not a UUID v4 without dashes; new files use one id for the pair (see CONTRIBUTING.md)"


def check_pair_metadata(documents, data, sigma_path=None, system_log_path=None):
    """Warnings where the twin and the System Log file describe the same rule differently."""
    problems = []
    titles = {d.get("title") for d in documents}
    if data.get("title") not in titles:
        problems.append(f"the System Log title {data.get('title')!r} is not the title of any Sigma document")
    dates = [d for d in (_as_date(doc.get("date")) for doc in documents) if d]
    created = _as_date(data.get("created_date"))
    if dates and created and min(dates) != created:
        problems.append(f"the earliest Sigma date {min(dates)} differs from created_date {created}")
    modified = _as_date(data.get("modified_date"))
    if modified and created and modified != created:
        sigma_modified = [d for d in (_as_date(doc.get("modified")) for doc in documents) if d]
        latest = max(sigma_modified) if sigma_modified else None
        if latest != modified:
            problems.append(f"modified_date is {modified} but the latest Sigma modified is {latest}")
    return problems


# -------- finding the pairs ---------

def _yaml_names(directory):
    full = os.path.join(REPO_ROOT, directory)
    if not os.path.isdir(full):
        return []
    return sorted(n for n in os.listdir(full) if n.endswith((".yml", ".yaml")))


def sigma_files():
    """Repo relative paths of every Sigma file."""
    return [f"{directory}/{name}" for directory in TWIN_DIRS.values() for name in _yaml_names(directory)]


def system_log_files():
    return [f"{directory}/{name}" for directory in TWIN_DIRS for name in _yaml_names(directory)]


def twin_of(system_log_path):
    """Repo relative path where the Sigma twin of a System Log file belongs."""
    directory, name = system_log_path.split("/", 1)
    return f"{TWIN_DIRS[directory]}/{name}"


def system_log_of(sigma_path):
    """Repo relative path of the System Log file a Sigma twin belongs to."""
    folder, name = sigma_path.rsplit("/", 1)
    for log_dir, sigma_dir in TWIN_DIRS.items():
        if sigma_dir == folder:
            return f"{log_dir}/{name}"
    raise ValueError(f"{sigma_path} is not in a Sigma twin folder ({sorted(TWIN_DIRS.values())})")


def all_references(paths):
    """Names and ids of the rules in the given Sigma files."""
    refs = set()
    for path in paths:
        try:
            refs |= _rule_references(load_documents(os.path.join(REPO_ROOT, path)))
        except SigmaFileError:
            pass
    return refs


def added_system_log_files(base_commit):
    """System Log files added since base_commit (committed or not), as repo relative paths."""
    result = schema_checks._git("diff", "--name-status", "--diff-filter=A", base_commit)
    if result.returncode != 0:
        raise RuntimeError(f"git diff failed: {result.stderr.strip()}")
    added = [line.split("\t")[1] for line in result.stdout.splitlines() if "\t" in line]
    untracked = schema_checks._git("ls-files", "--others", "--exclude-standard").stdout.split("\n")
    prefixes = tuple(f"{d}/" for d in TWIN_DIRS)
    return sorted({p for p in added + untracked if p.startswith(prefixes) and p.endswith((".yml", ".yaml"))})
