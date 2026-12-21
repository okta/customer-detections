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
CI runs `yamllint` and `pytest`. Sigma twins in `sigma/` are linted with `.yamllint-sigma` (4-space indentation), checked against the Sigma format, and compared with their System Log file: the file names match, the System Log `id` is the Sigma `id` without dashes, and both match the same event types. A new detection or hunt should come with a Sigma twin; for now a missing twin is a warning. One of the checks scans every file in the repo (detections, hunts, Sigma rules, osquery checks, workflows and docs) for information that must not be published: internal ticket keys, internal hosts and org names, Slack references, internal email addresses, tenant URLs and object ids, IP addresses in queries, and secrets such as cloud keys, tokens and private keys.

* Individual `first.last@okta.com` addresses (for example an author attribution) are fine. Other `@okta.com` addresses, such as service accounts and aliases, fail the check.
* Links to CDN or cloud storage hosts, undefanged abuse hosts (write `webhook[.]site`) and internal tool names only produce a warning.
* If a match is safe to publish, add an entry with a reason to `tests/internal_info_allowlist.yml`. Reviewers read the reason, and an entry that no longer matches anything fails the test.
* The scan cannot read pull request descriptions or commit messages, so keep internal ticket links and names out of those too.

Run it locally with `pytest tests/test_internal_info_checks.py`.

## Getting in touch

### Have a question or problem?
Please do not open issues for general support or usage questions. Instead, join us over in the [Okta Community Page](https://www.okta.com/services/the-okta-community/) and post your question there in the correct category with a descriptive tag.

### Vulnerability Reporting
Please do not report security vulnerabilities on the public GitHub issue tracker. The [Responsible Disclosure Program](https://www.okta.com/content/dam/okta---digital/en_us/legal/okta-vulnerability-disclosure-policy_v2.0.pdf) details the procedure for disclosing security issues.
