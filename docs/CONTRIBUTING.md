# Contributing to the OpenMCS (formerly OpenMCX) server

Thank you for helping. This file says how a change gets into openmcs-server. How the code works is in the
[developer guide](DEVELOPER_GUIDE.md); the same steps for every OpenMCS repository are on
[openmcs.com/community/contribute](https://openmcs.com/community/contribute/).

## 1. Before you start

- For anything larger than a small fix, open an issue first, or write to contact@openmcs.com, so the approach is agreed
  before you spend time on it.
- Read the [developer guide](DEVELOPER_GUIDE.md) for the part you want to change, the
  [coding style](CODING_STYLE.md) and [how to build](BUILD.md). What the system supports and does not support
  is in [FEATURES](FEATURES.md) and [LIMITATIONS](LIMITATIONS.md); the specification versions are in
  [SPECS](SPECS.md).

## 2. Contributor licence agreement

A pull request can be merged only once its author is covered by a signed contributor licence agreement. Sign once; it
covers every OpenMCS repository.

- [Individual CLA](https://openmcs.com/community/contribute/cla-individual/): you contribute on your own behalf.
- [Entity CLA](https://openmcs.com/community/contribute/cla-entity/): an organisation lets its people contribute and
  lists who is covered.

## 3. Build

Everything builds in Docker; nothing is installed on the host. The images and the commands are in
[docs/BUILD.md](BUILD.md).

## 4. Tests

How the tests work, and how to add a scenario, is in the
[developer guide, section 9](DEVELOPER_GUIDE.md#9-testing).

### Required: the regression test

Run the regression test and report its result in the pull request. `tools/regress.py` prepares a fresh lab in Docker
for each scenario, drives the clients through the procedure, checks the state they and the servers report and the
messages on the wire, then tears the lab down ([developer guide section 9.2](DEVELOPER_GUIDE.md#92-integration-scenarios-and-the-lab-matrix)):

```bash
tools/fetch-dependencies.py
tools/regress.py --list
tools/regress.py --images <tag> --client-image openmcx-client:<tag> --all --transport both --jobs 2
```

The results are in `artifacts/regress-<stamp>/` (`summary.md`, `summary.json`). While you work, `--select smoke` or
`--select =<lab>` runs a part of the matrix; run the full regression before you open the pull request. For a new
procedure, add a scenario that covers it, including the negative case
([section 9.4](DEVELOPER_GUIDE.md#94-adding-a-scenario-and-a-lab)).

## 5. Style

- Follow the [coding style](CODING_STYLE.md). `tools/format` formats C++, Go and Python; `tools/format --check`
  and `tools/lint` check them in the `openmcx-lint` image. Formatting changes go in commits of their own.
- Cite the specification: the file header names the specifications and versions, and every function names the deepest
  clause it implements. Mark deviations (`// Deviation from TS … clause …: … because …`) and gaps
  (`// Not implemented: TS … clause …`).
- Follow the Release 19 text. Where the code and the specification disagree, the code is fixed. An error in the
  specification itself goes in the [correction candidates](3GPP_CORRECTION_CANDIDATES.md).
- Keep the documentation in step: when the code and a guide disagree, correct the guide in the same commit, and update
  FEATURES and LIMITATIONS when what the system supports changes.

## 6. Commits and pull requests

- Work on a branch off `origin/main`.
- A commit subject is the area, a colon and what changes, stated as behaviour, for example
  `server: a re-INVITE without MC service information refreshes the session`. The body explains why, cites the clauses
  and says how the change was verified (which labs, over which transport), or that it has not been run yet.
- The pull request says what changed, why, and which tests and labs you ran. A maintainer reviews it; once accepted it
  is merged to `main`.

## 7. Licence

OpenMCS is licensed under the GNU Affero General Public License v3 ([LICENSE](../LICENSE), [NOTICE](../NOTICE)). Your
contribution is distributed under the same licence, and under the terms of the contributor licence agreement you
signed.

## 8. Questions

Open an issue, or write to contact@openmcs.com.
