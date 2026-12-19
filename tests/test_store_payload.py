"""The store job's payload build, and the transport it must never use again.

Run 34214318274 (Sep 8) died in "Build storeScanResults payload" with
"Argument list too long": the AI analysis had been passed through an
environment variable, and one scan's analysis is hundreds of kilobytes. Linux
caps a single argument or environment string at about 128KB, so the runner could
not even start the step. dbeaaf1 moved the analysis to a file.

Two things are pinned here. The builder (`tools/enrich.py` then
`tools/store-payload.py`, exactly as the step runs them) produces a valid payload
from a report far past that limit. And no workflow step may put report or
analysis content into `env:` or `run:` — only paths and small scalars — so the
same mistake is caught by a test instead of by a client's first scan.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
ENRICH = ROOT / "tools" / "enrich.py"
STORE_PAYLOAD = ROOT / "tools" / "store-payload.py"
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.y*ml"))

#: What the platform will not carry in one argument or environment string.
ARG_LIMIT = 128 * 1024

ROUTING = {
    "scan_id": "dnsguard-123",
    "client_id": "acme",
    "client_name": "Acme Health",
    "target": "acme.example",
    "consensus_status": "success",
}


def run(tool: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(tool), *args], capture_output=True, text=True, cwd=str(ROOT)
    )


def build(report: Path, out: Path, **routing: str) -> subprocess.CompletedProcess:
    r = {**ROUTING, **routing}
    return run(
        STORE_PAYLOAD,
        "--report", str(report),
        "--scan-id", r["scan_id"],
        "--client-id", r["client_id"],
        "--client-name", r["client_name"],
        "--target", r["target"],
        "--consensus-status", r["consensus_status"],
        "-o", str(out),
    )  # fmt: skip


def write(path: Path, data: Any) -> Path:
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def a_finding(i: int) -> dict[str, Any]:
    return {
        "title": f"Finding {i}",
        "severity": "high",
        "confidence": "confirmed",
        "fingerprint": f"fp-{i}",
        "description": "A record set that needs attention. " * 40,
        "remediation": "Correct the record.",
        "evidence": {"records": [f"host{i}.acme.example. 300 IN A 192.0.2.{i % 250}"] * 10},
    }


def an_analysis() -> dict[str, Any]:
    return {
        "consensus_severity": "HIGH",
        "confidence_percent": 91.0,
        "successful_models": 13,
        "total_models": 15,
        "severity_distribution": {"HIGH": 13},
        "aggregated_remediation": ["Correct the record."],
        "compliance_impact": {"control_mappings": {"SOC2": ["CC6.1"]}},
    }


# ── the builder, on input far past the argument limit ────────────────────────


def test_a_report_over_a_megabyte_builds_a_valid_payload(tmp_path):
    """The step's own two commands, on a report eight times what an argument
    can hold, with an analysis that is itself past the limit."""
    findings = [a_finding(i) for i in range(600)]
    report = write(
        tmp_path / "report.json",
        {"domain": "acme.example", "findings": findings, "tools_used": ["internal"]},
    )
    assert report.stat().st_size >= 1024 * 1024, "the fixture must actually be over 1MB"
    analysis = write(tmp_path / "consensus.json", [an_analysis() for _ in findings])
    assert analysis.stat().st_size > ARG_LIMIT, "the analysis must be past the limit too"

    enriched = tmp_path / "enriched.json"
    result = run(
        ENRICH, "--report", str(report), "--consensus-file", str(analysis), "-o", str(enriched)
    )
    assert result.returncode == 0, result.stderr
    payload_path = tmp_path / "payload.json"
    result = build(enriched, payload_path)
    assert result.returncode == 0, result.stderr

    raw = payload_path.read_bytes()
    # The workflow's own validation gate: first byte {, last two }\n, parses.
    assert raw[:1] == b"{"
    assert raw[-2:] == b"}\n"
    payload = json.loads(raw)

    for key, value in ROUTING.items():
        if key != "consensus_status":
            assert payload[key] == value
    assert payload["product_id"] == "dnsguard"
    assert payload["status"] == "completed"
    assert payload["consensus"] == {"status": "success"}
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", payload["timestamp"])
    assert "tools_used" not in payload
    assert payload["domain"] == "acme.example"
    assert len(payload["findings"]) == len(findings)
    assert payload["ai_consensus_severity"] == "HIGH"
    assert len(payload["ai_consensus_findings"]) == len(findings)


# ── the shape the dashboard reads, unchanged from the jq it replaced ─────────


def test_the_shape_is_the_report_minus_tools_used_plus_the_routing_fields(tmp_path):
    """`del(.tools_used) + {product_id, scan_id, client_id, client_name, target,
    status, consensus: {status}, timestamp}`, field for field."""
    report = {"domain": "acme.example", "findings": [{"t": 1}], "tools_used": ["x"], "grade": "B"}
    out = tmp_path / "payload.json"
    assert build(write(tmp_path / "r.json", report), out).returncode == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    timestamp = payload.pop("timestamp")
    assert timestamp
    assert payload == {
        "domain": "acme.example",
        "findings": [{"t": 1}],
        "grade": "B",
        "product_id": "dnsguard",
        "scan_id": "dnsguard-123",
        "client_id": "acme",
        "client_name": "Acme Health",
        "target": "acme.example",
        "status": "completed",
        "consensus": {"status": "success"},
    }


def test_routing_fields_override_the_reports_own(tmp_path):
    """As jq's `+` did: the tenant the workflow resolved is the tenant stored,
    whatever the report says about itself."""
    report = {"client_id": "someone-else", "status": "draft", "scan_id": "old", "findings": []}
    out = tmp_path / "payload.json"
    assert build(write(tmp_path / "r.json", report), out).returncode == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["client_id"] == "acme"
    assert payload["scan_id"] == "dnsguard-123"
    assert payload["status"] == "completed"


def test_a_skipped_analysis_is_recorded_as_such(tmp_path):
    """The analysis job is skipped when nothing needed asking about."""
    out = tmp_path / "payload.json"
    report = write(tmp_path / "r.json", {"findings": []})
    assert build(report, out, consensus_status="skipped").returncode == 0
    assert json.loads(out.read_text(encoding="utf-8"))["consensus"] == {"status": "skipped"}


def test_non_ascii_survives_unescaped(tmp_path):
    out = tmp_path / "payload.json"
    report = write(tmp_path / "r.json", {"findings": []})
    assert build(report, out, client_name="Zoë Café").returncode == 0
    assert "Zoë Café" in out.read_text(encoding="utf-8")


def test_a_missing_report_is_a_usage_error(tmp_path):
    result = build(tmp_path / "nope.json", tmp_path / "payload.json")
    assert result.returncode == 2
    assert "no such report" in result.stderr
    assert not (tmp_path / "payload.json").exists()


@pytest.mark.parametrize("content", ["{not json", "[1, 2]"])
def test_a_report_that_is_not_a_json_object_is_a_usage_error(tmp_path, content):
    (tmp_path / "r.json").write_text(content, encoding="utf-8")
    assert build(tmp_path / "r.json", tmp_path / "payload.json").returncode == 2


# ── no workflow step carries report or analysis content inline ───────────────
#
# Any `${{ }}` expression in a step's `env:` or `run:` is expanded into the
# process's environment or command line before the step starts. That is fine
# for a scan id and fatal for a report. Outputs are judged by name: anything
# that names findings, a report, an analysis or an encoded blob is content
# unless the name says it is a path, a count or a flag.

EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
OUTPUT_REF = re.compile(r"\b(?:needs|steps)\.[\w-]+\.outputs\.([\w-]+)")
CONTENT_NAME = re.compile(r"findings|report|consensus|analysis|payload|b64|json", re.IGNORECASE)
SMALL_NAME = re.compile(r"^(has|is)_|_(file|path|dir|count|status|id)$", re.IGNORECASE)
WHOLE_OBJECT = re.compile(
    r"\b(?:fromjson|tojson)\s*\(\s*(?:needs|steps)\b|\bfromjson\s*\([^)]*outputs\.", re.IGNORECASE
)


def inline_content(expression: str) -> str | None:
    """Why this expression would put content on the command line, or None."""
    if WHOLE_OBJECT.search(expression):
        return "expands a whole JSON object from a job or step output"
    for name in OUTPUT_REF.findall(expression):
        if CONTENT_NAME.search(name) and not SMALL_NAME.search(name):
            return f"expands output `{name}`, which carries content, not a path"
    return None


def inline_content_violations(workflow: dict[str, Any], source: str = "") -> list[str]:
    """Every `env:` value (workflow, job and step) and every `run:` that would
    expand report or analysis content instead of a path."""
    found: list[str] = []

    def check(where: str, text: Any) -> None:
        for expression in EXPRESSION.findall(str(text)):
            reason = inline_content(expression)
            if reason:
                found.append(f"{source}{where}: ${{{{{expression.strip()}}}}} {reason}")

    for key, value in (workflow.get("env") or {}).items():
        check(f"env.{key}", value)
    for job_id, job in (workflow.get("jobs") or {}).items():
        for key, value in (job.get("env") or {}).items():
            check(f"jobs.{job_id}.env.{key}", value)
        for index, step in enumerate(job.get("steps") or []):
            label = f"jobs.{job_id}.steps[{step.get('name') or index}]"
            for key, value in (step.get("env") or {}).items():
                check(f"{label}.env.{key}", value)
            if "run" in step:
                check(f"{label}.run", step["run"])
    return found


@pytest.mark.parametrize("path", WORKFLOWS, ids=lambda p: p.name)
def test_no_workflow_expands_report_or_analysis_content_inline(path):
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(workflow, dict), f"{path.name} did not parse to a mapping"
    assert inline_content_violations(workflow, f"{path.name}: ") == []


def test_there_are_workflows_to_check():
    """A glob that matches nothing makes the check above vacuously green."""
    assert any(p.name == "dns-analysis.yml" for p in WORKFLOWS)


def test_the_store_step_reads_the_report_and_analysis_from_files():
    """The step that broke, as it stands now: artifacts on disk, then the two
    builders, with nothing large in its environment."""
    workflow = yaml.safe_load((ROOT / ".github/workflows/dns-analysis.yml").read_text("utf-8"))
    steps = {s.get("name"): s for s in workflow["jobs"]["store"]["steps"]}
    build_step = steps["Build storeScanResults payload"]
    assert "--consensus-file" in build_step["run"]
    assert "tools/store-payload.py" in build_step["run"]
    assert "--report" in build_step["run"]
    assert "jq " not in build_step["run"], "the payload build is tested Python now, not jq"
    for value in (build_step.get("env") or {}).values():
        for expression in EXPRESSION.findall(str(value)):
            assert re.search(r"outputs\.(scan_id|client_id|client_name|domain)\b|\.result\b",
                             expression), f"unexpected env input {expression!r}"  # fmt: skip


# The guard has to catch the thing it exists for, or it is decoration.


def _one_step(env: dict[str, str] | None = None, run_: str = "true") -> dict[str, Any]:
    step: dict[str, Any] = {"name": "Build payload", "run": run_}
    if env:
        step["env"] = env
    return {"jobs": {"store": {"runs-on": "ubuntu-latest", "steps": [step]}}}


@pytest.mark.parametrize(
    "workflow",
    [
        # The exact step that died in run 34214318274.
        pytest.param(
            _one_step({"CONSENSUS_B64": "${{ needs.ai-consensus.outputs.consensus_b64 }}"}),
            id="sep-8-consensus-through-env",
        ),
        pytest.param(
            _one_step(run_="echo '${{ needs.analyze.outputs.findings_b64 }}' | base64 -d"),
            id="findings-expanded-into-run",
        ),
        pytest.param(
            _one_step({"REPORT_JSON": "${{ toJSON(needs.analyze.outputs) }}"}),
            id="tojson-of-needs",
        ),
        pytest.param(
            _one_step({"R": "${{ fromJSON(steps.scan.outputs.report).findings }}"}),
            id="fromjson-of-the-report",
        ),
        pytest.param(
            {
                "env": {"ANALYSIS": "${{ needs.ai-consensus.outputs.analysis }}"},
                "jobs": {"j": {"steps": [{"run": "true"}]}},
            },
            id="workflow-level-env",
        ),
    ],
)
def test_the_guard_catches_content_passed_inline(workflow):
    assert inline_content_violations(workflow) != []


@pytest.mark.parametrize(
    "expression",
    [
        "${{ steps.scan.outputs.report_file }}",
        "${{ needs.analyze.outputs.scan_id }}",
        "${{ needs.analyze.outputs.has_findings }}",
        "${{ needs.ai-consensus.result }}",
        "${{ needs.analyze.outputs.client_name || inputs.client_name }}",
        "${{ secrets.STORE_SCAN_RESULTS_URL }}",
        "${{ fromJSON(inputs.enable_subdomains) }}",
    ],
)
def test_the_guard_lets_paths_and_scalars_through(expression):
    assert inline_content_violations(_one_step({"X": expression}, run_=expression)) == []
