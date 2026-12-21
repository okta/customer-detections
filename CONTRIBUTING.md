# Contributing to Okta Projects
A big welcome and thank you for considering contributing to the Okta open source projects. It’s people like you that make it a reality for users in our community.

Reading and following these guidelines will help us make the contribution process easy and effective for everyone involved. It also communicates that you agree to respect the time of the developers managing and developing these open source projects. In return, we will reciprocate that respect by addressing your issue, assessing changes, and helping you finalize your pull requests.

### Quicklinks
* [Code of Conduct](#code-of-conduct)
* [Getting Started](#getting-started)
    * [Making Changes](#making-changes)
    * [Opening Issues](#opening-issues)
    * [Submitting Pull Requests](#submitting-pull-requests)
    * [Checks that run on every pull request](#checks-that-run-on-every-pull-request)
    * [Writing a Sigma twin](#writing-a-sigma-twin)
* [Getting in Touch](#getting-in-touch)
    * [Have a question or problem?](#have-a-question-or-problem)
    * [Vulnerability Reporting](#vulnerability-reporting)

## Code of Conduct
By participating and contributing to this project, you are expected to uphold our [Code of Conduct](https://github.com/okta/customer-detections/blob/master/CODE-OF-CONDUCT.md).

## Getting Started

### Making Changes
When contributing to a repository, the first step is to open an issue in that repository to discuss the change you wish to make before making them.

### Opening Issues
Before you submit a new issue please make sure to search all open and closed issues. It is possible your feature request/issue has already been answered.

This repo includes an issue template that will walk through all the places to check before submitting your issue here. Please follow the instructions there to make sure this is not a duplicate issue and we have everything we need to research and reproduce this problem.

### Submitting Pull Requests
Same goes for PRs, please search all open and closed PRs before submitting a new one. We do not want duplicate effort.

In general, we follow the "fork-and-pull" Git workflow.

* Fork the repository to your own Github account
* Clone the project to your machine
* Create a branch locally with a succinct but descriptive name
* Commit changes to the branch
* Push changes to your fork
* Open a Pull Request in the repository (not your own fork) and follow the PR template so that we can efficiently review the changes.

NOTE: Be sure to merge the latest from "upstream" before making a pull request.

### Checks that run on every pull request
CI runs `yamllint` and `pytest`. Sigma twins in `sigma/` are linted with `.yamllint-sigma` (4-space indentation), checked against the Sigma format, and compared with their System Log file: the file names match, a System Log `id` that is a UUID v4 is the Sigma `id` without dashes, and both match the same event types. A new detection or hunt should come with a Sigma twin; for now a missing twin is a warning. One of the checks scans every file in the repo (detections, hunts, Sigma rules, osquery checks, workflows and docs) for information that must not be published: internal ticket keys, internal hosts and org names, Slack references, internal email addresses, tenant URLs and object ids, IP addresses in queries, and secrets such as cloud keys, tokens and private keys.

* Individual `first.last@okta.com` addresses (for example an author attribution) are fine. Other `@okta.com` addresses, such as service accounts and aliases, fail the check.
* Links to CDN or cloud storage hosts, undefanged abuse hosts (write `webhook[.]site`) and internal tool names only produce a warning.
* If a match is safe to publish, add an entry with a reason to `tests/internal_info_allowlist.yml`. Reviewers read the reason, and an entry that no longer matches anything fails the test.
* The scan cannot read pull request descriptions or commit messages, so keep internal ticket links and names out of those too.

Run it locally with `pytest tests/test_internal_info_checks.py`.

### Writing a Sigma twin
Every detection or hunt is a pair: the System Log file in `detections/` or `hunts/`, and a Sigma twin with the same file name in `sigma/detections/` or `sigma/hunts/`. A new detection should come with its twin; for now a missing twin is a warning. The [Sigma documentation](https://sigmahq.io/docs/) explains the format; start with [Sigma rules](https://sigmahq.io/docs/basics/rules.html), then modifiers, conditions, log sources and correlations.

**Pairing rules (checked in CI)**
* **One id for the pair.** Generate a random UUID v4 (`python3 -c 'import uuid; print(uuid.uuid4())'`). The Sigma `id` is the UUID with dashes; the System Log `id` is the same value without dashes. New detections and hunts must do this (CI fails a new file whose id is not a UUID v4). Existing detections whose id is not a UUID v4 keep that id, so integrations that already use it do not break; their twin gets its own random UUID v4. Keep the id when you edit or rename a rule; a new id is only for a major change of logic, a derived rule that is kept alongside the original, or a merge of rules.
* **Same event types.** Every `eventType` in the System Log filter appears in the Sigma `detection` with the matching operator: `eventType` for `eq`, `eventType|startswith` for `sw`, `eventType|endswith` for `ew` and `eventType|contains` for `co`. Other modifiers on `eventType` are not supported.
* **Same file name**, 10 to 70 lowercase letters, digits and underscores.
* **Indentation.** Sigma files use 4 spaces (checked with `.yamllint-sigma`); the System Log files use 2.

**Sigma fields**
* **Required:** `title`, `id`, `logsource` and `detection`. A correlation rule needs `title`, `id` and `correlation`.
* **Recommended (a missing field is a warning):** `status`, `description`, `references`, `author`, `date`, `tags`, `falsepositives` and `level`, plus `modified` once the rule has changed. Add a `name` (lowercase letters, digits and underscores) to any rule that a correlation refers to.
* **`status`** is `stable`, `test`, `experimental`, `deprecated` or `unsupported`. **`level`** is `informational`, `low`, `medium`, `high` or `critical`: informational, low and medium are informative, while high and critical should lead to an immediate review. Dates are written `YYYY-MM-DD`.
* **`modified`** changes only when you change the title, the detection, the level or the log source.
* **Title and description** are short and do not start with "Detects when", "Detects if" or "This rule" (a warning).
* **Log source:** `product: okta` and `service: okta`.
* **Tags:** lowercase ATT&CK tags such as `attack.impact` (tactics use underscores, for example `attack.credential_access`) and `attack.t1531` for a technique.
* **Conditions:** `detection.condition` can only use search identifiers defined in the rule, such as `selection`, `selection and not filter` or `1 of selection_*`. Avoid `1 of them` and `all of them`, which the Sigma community does not accept (a warning). Pipe aggregations such as `| count()` are not supported; counting or thresholds go in a second YAML document of type `correlation` (for example `event_count` or `value_count`, with `group-by`, `timespan` and `condition`) that refers to the base rule by its `name`. The pair `id` is the id of the first document, the base rule.
* **Fields, not keywords.** Every search identifier matches on fields, because a System Log filter cannot search free text. Several values for one field are a list (OR); several fields in one identifier must all match (AND).
* **Prevention advice** has no Sigma field; put it in the `description`.

```yaml
title: Okta Administrator Privileges Revoked
id: 4163f7ec-697c-4f4f-bf87-034f2c1dc24e
name: okta_admin_privileges_revoked
status: test
description: Matches each successful Okta administrator privilege revocation.
references:
    - https://attack.mitre.org/techniques/T1531/
author: Okta
date: 2026-12-16
tags:
    - attack.impact
    - attack.t1531
logsource:
    product: okta
    service: okta
detection:
    selection:
        eventType: user.account.privilege.revoke
        outcome.result: SUCCESS
    condition: selection
falsepositives:
    - Single revocations during normal offboarding or role changes.
level: informational
```

The matching System Log file has `id: 4163f7ec697c4f4fbf87034f2c1dc24e` and the filter `eventType eq "user.account.privilege.revoke" and outcome.result eq "SUCCESS"`. See `sigma/detections/multiple_admin_privileges_revoked.yml` for a base rule with a correlation.

## Getting in touch

### Have a question or problem?
Please do not open issues for general support or usage questions. Instead, join us over in the [Okta Community Page](https://www.okta.com/services/the-okta-community/) and post your question there in the correct category with a descriptive tag.

### Vulnerability Reporting
Please do not report security vulnerabilities on the public GitHub issue tracker. The [Responsible Disclosure Program](https://www.okta.com/content/dam/okta---digital/en_us/legal/okta-vulnerability-disclosure-policy_v2.0.pdf) details the procedure for disclosing security issues.
