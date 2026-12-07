"""Every action a workflow runs is pinned to a commit, not a tag.

A tag is a pointer the action's owner, or anybody who takes over their
account, can move. In 2026 the release tags of a widely used security action
were re-pointed at malicious commits, and every workflow that named a tag ran
the attacker's code on its next run with the job's token and secrets. A 40-hex
commit SHA cannot be moved. The `# vX.Y.Z` comment beside it is for the people
who read and update the pin. GitHub ignores it.

This file holds that line. Each workflow is parsed with a real YAML parser, so
a `uses:` cannot hide behind indentation or a flow mapping, and both shapes are
collected: the step-level `uses:` of an action and the job-level `uses:` of a
reusable workflow.

Two kinds of reference are exempt, and both exemptions are deliberate:

* Local (`./...`): the code is in this repository, at this commit.
* `IronCityIT/...`: our own org. The consensus engine's `analyze.yml@main` is a
  contract owned and versioned by that repository, not by this one. Pinning it
  here would quietly fork the contract every time the engine ships a fix.
  Write access to it is the same trust boundary as write access to this repo.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))

SHA = re.compile(r"^[0-9a-f]{40}$")
# Our own org. See the module docstring for why it is exempt.
TRUSTED_OWNER = "IronCityIT/"
# `uses: owner/repo@<sha> # v1.2.3`, read from the raw text because a YAML
# parser throws comments away.
PINNED_LINE = re.compile(r"uses:\s*([^\s#]+)@([0-9a-f]{40})\b(.*)$")
VERSION_COMMENT = re.compile(r"#\s*v\d+\.\d+\.\d+\b")


def collect_uses(workflow: Any) -> list[str]:
    """Every `uses:` in a parsed workflow, job-level and step-level."""
    found: list[str] = []
    jobs = workflow.get("jobs") if isinstance(workflow, dict) else None
    for job in (jobs or {}).values():
        if not isinstance(job, dict):
            continue
        if "uses" in job:
            found.append(str(job["uses"]))
        for step in job.get("steps") or []:
            if isinstance(step, dict) and "uses" in step:
                found.append(str(step["uses"]))
    return found


def unpinned(refs: list[str]) -> list[str]:
    """The refs that would run code somebody else can change under us."""
    bad = []
    for ref in refs:
        if ref.startswith("./") or ref.startswith(TRUSTED_OWNER):
            continue
        _, _, version = ref.partition("@")
        if not SHA.match(version):
            bad.append(ref)
    return bad


def pins_without_a_version(text: str) -> list[str]:
    """SHA-pinned `uses:` lines that do not say which release they are."""
    missing = []
    for number, line in enumerate(text.splitlines(), 1):
        match = PINNED_LINE.search(line)
        if match and not VERSION_COMMENT.search(match.group(3)):
            missing.append(f"{number}: {line.strip()}")
    return missing


def load(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def test_there_are_workflows_to_check() -> None:
    # A glob that matches nothing would make every test below pass vacuously.
    names = {path.name for path in WORKFLOWS}
    assert {"ci.yml", "dns-analysis.yml"} <= names


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_every_action_is_pinned_to_a_commit(path: Path) -> None:
    refs = collect_uses(load(path))
    assert refs, f"{path.name} has no `uses:` at all; the parser is not seeing the jobs"
    assert unpinned(refs) == [], (
        f"{path.name} runs actions by a movable ref. Pin each one to the "
        "40-hex commit of a release and keep the version in a `# vX.Y.Z` comment."
    )


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_every_pin_says_which_release_it_is(path: Path) -> None:
    # A bare SHA is safe but unreviewable: nobody can tell whether it is a
    # release, how old it is, or what updating it would cross.
    assert pins_without_a_version(path.read_text(encoding="utf-8")) == [], path.name


# The checker has to be able to fail, or the two tests above prove nothing.

TAGGED = """
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
"""


def test_a_tag_is_caught() -> None:
    assert unpinned(collect_uses(yaml.safe_load(TAGGED))) == ["actions/checkout@v4"]


def test_a_third_party_reusable_workflow_on_a_branch_is_caught() -> None:
    workflow = yaml.safe_load(
        """
jobs:
  scan:
    uses: someone/else/.github/workflows/scan.yml@main
"""
    )
    assert unpinned(collect_uses(workflow)) == ["someone/else/.github/workflows/scan.yml@main"]


def test_a_short_or_uppercase_sha_is_not_a_pin() -> None:
    short = "actions/checkout@3d3c42e"
    upper = "actions/checkout@" + "A" * 40
    assert unpinned([short, upper]) == [short, upper]


def test_a_full_sha_local_action_and_our_own_org_pass() -> None:
    assert (
        unpinned(
            [
                "actions/checkout@" + "0" * 40,
                "./.github/actions/local",
                "IronCityIT/consensus-engine/.github/workflows/analyze.yml@main",
            ]
        )
        == []
    )


def test_a_pin_without_a_version_comment_is_caught() -> None:
    bare = "      - uses: actions/checkout@" + "0" * 40
    assert pins_without_a_version(bare) == ["1: " + bare.strip()]
    assert pins_without_a_version(bare + " # v7.0.1") == []
    # A major-only comment does not say which release it is.
    assert pins_without_a_version(bare + " # v7") == ["1: " + bare.strip() + " # v7"]
