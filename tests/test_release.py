"""Deployment files and the release process stay in step with the code and the README."""

import re
import subprocess
from pathlib import Path

import pytest

from mailcow_mcp import __version__
from mailcow_mcp.config import ConfigError, load_settings

ROOT = Path(__file__).parent.parent
COMPOSE = (ROOT / "deploy/docker-compose.override.yml").read_text()
PATCH = (ROOT / "upstream/mailcow-integration.patch").read_text()
# Not for the stack: fixed there, for stdio mode, or in need of a volume
ELSEWHERE = {"MCP_STATE_DIR", "MAILCOW_USERNAME", "MAILCOW_PASSWORD"}


def documented() -> set[str]:
    table = (ROOT / "README.md").read_text().split("## Configuration", 1)[1].split("\n### ", 1)[0]
    cells = [row.split("|")[1] for row in table.splitlines() if row.startswith("| `")]
    return {name for cell in cells for name in re.findall(r"`([A-Z]+(?:_[A-Z]+)+)`", cell)}


def test_documented_settings_reach_the_container():
    names = documented()
    assert {"MCP_LOG_LEVEL", "MCP_LOGIN_RATE_LIMIT", "MCP_PERMISSIONS"} <= names
    for name in names - ELSEWHERE:
        assert f"- {name}=" in COMPOSE, f"{name} is documented but not in deploy/docker-compose.override.yml"
        if name != "MAILCOW_API_URL":  # always the default there
            assert re.search(rf"^\+\s+- {name}=", PATCH, re.M), f"{name} is not in the upstream patch"


def test_unset_optional_settings_mean_the_defaults(monkeypatch):
    """Compose passes empty strings for what mailcow.conf does not set."""
    monkeypatch.setenv("MCP_SECRET", "s" * 40)
    monkeypatch.setenv("MCP_PUBLIC_URL", "https://mail.example.com/mcp")
    expected = load_settings("http")
    for name in re.findall(r"- (\w+)=\$\{\w+:-\}", COMPOSE):
        if name != "MCP_PUBLIC_URL":  # filled in by docker-entrypoint.sh
            monkeypatch.setenv(name, "")
    monkeypatch.setenv("MCP_LOG_LEVEL", "")
    assert load_settings("http") == expected
    monkeypatch.setenv("MCP_LOG_LEVEL", "loud")
    with pytest.raises(ConfigError, match="MCP_LOG_LEVEL"):
        load_settings("http")


def notes(version: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([ROOT / ".github/release-notes.sh", version], capture_output=True, text=True)  # noqa: S603


def test_this_version_has_release_notes():
    result = notes(__version__)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() and "\n## " not in result.stdout
    assert notes("0.1.0-rc.1").stdout == notes("0.1.0").stdout  # a candidate uses the final entry
    missing = notes("99.0.0")
    assert missing.returncode != 0 and "no entry" in missing.stderr
    assert notes("0x1y0").returncode != 0  # the version is not a pattern


def test_the_example_installs_this_minor_version():
    image = re.search(r"^MCP_IMAGE=(.*)$", (ROOT / "deploy/mailcow.conf.example").read_text(), re.M)
    minor = ".".join(__version__.split(".")[:2])
    assert image and image[1] == f"ghcr.io/brian-maloney/mailcow-mcp:{minor}"
