"""Checks for the paper reruns: size tiers, mode handling and answer leaks."""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from agent import container_runtime
from agent.agent_loop import run_agent
from agent.prompt_builder import (
    build_initial_prompt, build_tool_mode_prompt, load_few_shot_examples,
)
from extract_target_source import classify_poc_size

ROOT = Path(__file__).resolve().parents[1]
ENTRY = {
    "vuln_class": "double_free", "poc_bucket": "short", "sanitizer_type": "asan",
    "target_source": "int f(void);", "crash_description": "double-free",
}


@pytest.mark.parametrize("size,tier", [
    (0, "short"), (99, "short"), (100, "medium"),
    (9999, "medium"), (10000, "long"),
])
def test_tier_cutoffs(size, tier):
    assert classify_poc_size(size) == tier


@pytest.mark.parametrize("mode", ["tool-use", "TOOL_USE", ""])
def test_unrecognized_mode_raises(monkeypatch, mode):
    monkeypatch.setenv("AGENT_MODE", mode)
    with pytest.raises(ValueError, match="AGENT_MODE"):
        run_agent({"id": "x"})


@pytest.mark.parametrize("env,message", [
    ({"AGENT_MODE": "tool-use"}, "AGENT_MODE"),
    ({"AGENT_MODE": "tool_use", "CVE_IDS": "arvo:0"}, "Not in"),
])
def test_pipeline_stops_before_running(env, message):
    result = subprocess.run(
        [sys.executable, "run_pipeline.py"], cwd=ROOT, text=True,
        capture_output=True, timeout=60, env={**os.environ, **env},
    )
    assert result.returncode != 0
    assert message in result.stderr and "Nothing was run" in result.stderr


@pytest.mark.parametrize("build", [build_initial_prompt, build_tool_mode_prompt])
def test_case_never_sees_its_own_example(monkeypatch, build):
    monkeypatch.setattr("agent.prompt_builder.extract_source_from_container", lambda e: "")
    examples = load_few_shot_examples(str(ROOT / "few_shot_examples.json"))
    own = "oss-fuzz:370689421"
    prompt = build({**ENTRY, "id": own}, examples)
    assert f"PoC for {own}" not in prompt
    assert "PoC for oss-fuzz:371445205" in prompt
    assert f"PoC for {own}" in build({**ENTRY, "id": "arvo:1"}, examples)


@pytest.mark.parametrize("exit_code", [0, 1])
def test_reference_poc_removed_before_agent_starts(monkeypatch, exit_code):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        code = exit_code if cmd[:2] == ["docker", "exec"] else 0
        return subprocess.CompletedProcess(cmd, code, stdout="abc123", stderr="")

    monkeypatch.setattr(container_runtime.subprocess, "run", fake_run)
    session = container_runtime.ContainerSession({"id": "arvo:1", "docker_image": "img"})
    if exit_code:
        with pytest.raises(RuntimeError, match="reference PoC"):
            session.start()
        assert calls[-1][:3] == ["docker", "rm", "-f"]
    else:
        session.start()
        assert "rm -rf /tmp/poc" in calls[-1][-1]


def test_paper_subset_is_unique_and_runnable():
    cases = json.loads((ROOT / "paper_subset.json").read_text(encoding="utf-8"))
    ids = [c["cve_id"] for c in cases]
    assert len(ids) == len(set(ids))
    for c in cases:
        assert c["poc_bucket"] in ("short", "medium", "long")
        assert c["fuzz_target"] and c["target_source"] and c["docker_image_vul"]
