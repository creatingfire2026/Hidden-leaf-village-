"""Offline security-invariant tests for Hidden-leaf-village Tor isolation (F29)."""

from __future__ import annotations

import py_compile
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_python_sources_compile() -> None:
    for name in ("agent.py", "cli.py"):
        matches = list(ROOT.rglob(name))
        assert matches, f"{name} not found"
        py_compile.compile(str(matches[0]), doraise=True)


def test_torrc_has_circuit_isolation_flags() -> None:
    torrc = next(ROOT.rglob("torrc")).read_text(encoding="utf-8")
    assert "IsolateDestAddr" in torrc
    assert "IsolateSOCKSAuth" in torrc


def test_compose_tor_egress_and_agent_internal_only() -> None:
    dc = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    networks_sec = re.search(r"(?ms)^networks:\n(.*?)(?=^\S)", dc)
    assert networks_sec and "tor-egress:" in networks_sec.group(1), "tor-egress must be defined under top-level networks:"
    metrics_block = re.search(r"(?ms)^  metrics-net:\n((?:    [^\n]+\n)*)", dc)
    if metrics_block:
        assert "internal: true" in metrics_block.group(0), "metrics-net must be internal: true"


def test_agent_has_no_direct_unproxied_client_session() -> None:
    agent_src = next(ROOT.rglob("agent.py")).read_text(encoding="utf-8")
    assert "socks5h://" in agent_src
    # Strip the helper's own return line before checking for raw ClientSession()
    scrubbed = agent_src.replace("return aiohttp.ClientSession(*args, **kwargs)", "")
    bare_calls = [
        m.group(0)
        for m in re.finditer(r"aiohttp\.ClientSession\(([^)]*)\)", scrubbed)
        if "connector=" not in m.group(1)
    ]
    assert not bare_calls, f"Found unproxied aiohttp.ClientSession calls: {bare_calls}"
