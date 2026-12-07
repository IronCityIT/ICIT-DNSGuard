"""Every action a workflow runs is pinned to a commit, not a tag.

A tag is mutable: whoever controls the action's repository can move `v4` to
different code and our next run executes it with this repo's token and
secrets. A 40-hex commit SHA cannot be moved. The trailing `# vX.Y.Z`
comment on each pin is for humans; this test reads the parsed YAML, so it
checks the ref itself and cannot be satisfied by a comment.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parent.parent / ".github" / "workflows"

SHA = re.compile(r"[0-9a-f]{40}")

# The one reference allowed to float. consensus-engine is our own reusable
# workflow and its `main` is the AI-analysis contract of record for every
# product; moving this ref to a SHA is a separate decision for Bill, not
# something a pinning sweep gets to make. Exempted by exact path and ref —
# deliberately not a blanket IronCityIT/* rule, which would let any first-party
# action or a different ref of this one slip through unpinned.
EXEMPT = frozenset({"IronCityIT/consensus-engine/.github/workflows/analyze.yml@main"})


def is_pinned(ref: str) -> bool:
    """True when `ref` is local, pinned to a full commit SHA, or the named exemption."""
    if ref.startswith("./"):
        return True
    if ref in EXEMPT:
        return True
    _, sep, version = ref.rpartition("@")
    return bool(sep) and SHA.fullmatch(version) is not None


def workflow_files() -> list[Path]:
    return sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])


def uses_refs(workflow: Path) -> list[str]:
    """Every `uses:` in a workflow: reusable-workflow jobs and job steps."""
    doc = yaml.safe_load(workflow.read_text())
    refs = []
    for job in (doc.get("jobs") or {}).values():
        if "uses" in job:
            refs.append(job["uses"])
        for step in job.get("steps") or []:
            if "uses" in step:
                refs.append(step["uses"])
    return refs


def all_refs() -> list[tuple[str, str]]:
    return [(wf.name, ref) for wf in workflow_files() for ref in uses_refs(wf)]


def test_workflows_are_found():
    # Guards against the pin check passing vacuously because the glob or the
    # parser stopped seeing anything.
    assert workflow_files(), f"no workflows under {WORKFLOWS}"
    assert all_refs(), "no `uses:` references found in any workflow"


def test_every_action_is_pinned_to_a_commit_sha():
    unpinned = [f"{name}: {ref}" for name, ref in all_refs() if not is_pinned(ref)]
    assert not unpinned, (
        "pin these to a full 40-hex commit SHA with a `# vX.Y.Z` comment:\n  "
        + "\n  ".join(unpinned)
    )


def test_exemption_is_still_in_use():
    # A stale exemption is an open door nobody remembers. If the consensus
    # reference changes, this list has to be revisited on purpose.
    refs = {ref for _, ref in all_refs()}
    assert refs >= EXEMPT, f"exemption no longer used, remove it: {sorted(EXEMPT - refs)}"


@pytest.mark.parametrize(
    "ref",
    [
        "actions/checkout@08c6903cd8c0fde910a37f88322edcfb5dd907a8",
        "./.github/workflows/local.yml",
        "./.github/actions/thing",
        "IronCityIT/consensus-engine/.github/workflows/analyze.yml@main",
    ],
)
def test_accepts(ref):
    assert is_pinned(ref)


@pytest.mark.parametrize(
    "ref",
    [
        "actions/checkout@v4",
        "actions/checkout@v4.2.2",
        "actions/checkout@main",
        "actions/checkout",
        # Short SHAs are resolvable but ambiguous, and uppercase is not what
        # git prints; both are rejected so there is one canonical form.
        "actions/checkout@08c6903",
        "actions/checkout@08C6903CD8C0FDE910A37F88322EDCFB5DD907A8",
        "actions/checkout@08c6903cd8c0fde910a37f88322edcfb5dd907a8a",
        "docker://alpine:3.20",
        # The exemption is the exact path and ref, not the repository or org.
        "IronCityIT/consensus-engine/.github/workflows/analyze.yml@v1",
        "IronCityIT/consensus-engine/.github/workflows/other.yml@main",
        "IronCityIT/some-action@main",
    ],
)
def test_rejects(ref):
    assert not is_pinned(ref)
