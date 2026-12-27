"""Tests for one-command MCP client config registration."""

from __future__ import annotations

import json
from pathlib import Path

from win_dev_doctor.mcp_setup import configure_client, detect_installed_clients


def test_configure_claude_code_adds_and_preserves_existing_servers(tmp_path: Path) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text(json.dumps({"mcpServers": {"other": {"command": "npx"}}}), encoding="utf-8")

    dry = configure_client("claude-code", cwd=tmp_path, dry_run=True)
    assert dry.status == "added"
    assert "win-dev-doctor" not in json.loads(cfg.read_text(encoding="utf-8"))["mcpServers"]

    res = configure_client("claude-code", cwd=tmp_path, dry_run=False)
    assert res.status == "added"
    assert res.backup_path == tmp_path / ".mcp.json.bak"
    assert res.backup_path.exists()

    saved = json.loads(cfg.read_text(encoding="utf-8"))
    assert "other" in saved["mcpServers"]
    assert saved["mcpServers"]["win-dev-doctor"] == {
        "command": "uvx",
        "args": ["--from", "win-dev-doctor", "wdd", "mcp"],
    }

    again = configure_client("claude-code", cwd=tmp_path, dry_run=False)
    assert again.status == "unchanged"


def test_configure_vscode_uses_servers_key_and_stdio_type(tmp_path: Path) -> None:
    res = configure_client("vscode", use_uvx=False, cwd=tmp_path, dry_run=False)
    assert res.status == "added"
    cfg = tmp_path / ".vscode" / "mcp.json"
    saved = json.loads(cfg.read_text(encoding="utf-8"))
    assert saved["servers"]["win-dev-doctor"] == {
        "type": "stdio",
        "command": "wdd",
        "args": ["mcp"],
    }


def test_remove_client_entry(tmp_path: Path) -> None:
    configure_client("cursor", home=tmp_path, dry_run=False)
    removed = configure_client("cursor", home=tmp_path, remove=True, dry_run=False)
    assert removed.status == "removed"
    saved = json.loads((tmp_path / ".cursor" / "mcp.json").read_text(encoding="utf-8"))
    assert "win-dev-doctor" not in saved["mcpServers"]


def test_invalid_json_returns_error_without_overwriting(tmp_path: Path) -> None:
    cfg = tmp_path / ".mcp.json"
    cfg.write_text("{not valid json", encoding="utf-8")
    res = configure_client("claude-code", cwd=tmp_path, dry_run=False)
    assert res.status == "error"
    assert cfg.read_text(encoding="utf-8") == "{not valid json"


def test_detect_installed_clients(tmp_path: Path) -> None:
    (tmp_path / ".cursor").mkdir()
    (tmp_path / ".mcp.json").write_text("{}", encoding="utf-8")
    found = detect_installed_clients(home=tmp_path, cwd=tmp_path)
    assert "cursor" in found
    assert "claude-code" in found


def test_inspect_client_config_reports_valid_json_without_writing(tmp_path: Path, monkeypatch) -> None:
    from win_dev_doctor.mcp_setup import inspect_client_config

    config_dir = tmp_path / ".cursor"
    config_dir.mkdir()
    config = config_dir / "mcp.json"
    original = '{"mcpServers": {"one": {"command": "uvx"}}}'
    config.write_text(original, encoding="utf-8")
    monkeypatch.setattr("win_dev_doctor.mcp_setup.resolve_client_path", lambda client_id: config)

    status, detail = inspect_client_config("cursor")

    assert status == "valid"
    assert "1 server entries" in detail
    assert config.read_text(encoding="utf-8") == original


def test_inspect_client_config_reports_duplicate_server_names(tmp_path: Path, monkeypatch) -> None:
    from win_dev_doctor.mcp_setup import inspect_client_config

    config = tmp_path / "mcp.json"
    config.write_text(
        '{"mcpServers": {"alpha": {"command": "one"}, "alpha": {"command": "two"}}}',
        encoding="utf-8",
    )
    monkeypatch.setattr("win_dev_doctor.mcp_setup.resolve_client_path", lambda client_id: config)

    status, detail = inspect_client_config("cursor")

    assert status == "error"
    assert "Duplicate server entries: alpha" in detail


def test_inspect_client_config_reports_invalid_json(tmp_path: Path, monkeypatch) -> None:
    from win_dev_doctor.mcp_setup import inspect_client_config

    config = tmp_path / "mcp.json"
    config.write_text('{"mcpServers": ', encoding="utf-8")
    monkeypatch.setattr("win_dev_doctor.mcp_setup.resolve_client_path", lambda client_id: config)

    status, detail = inspect_client_config("cursor")

    assert status == "error"
    assert "Invalid config syntax" in detail


def test_inspect_client_config_accepts_toml(tmp_path: Path, monkeypatch) -> None:
    from win_dev_doctor.mcp_setup import inspect_client_config

    config = tmp_path / "mcp.toml"
    config.write_text('[mcpServers.alpha]\ncommand = "uvx"\n', encoding="utf-8")
    monkeypatch.setattr("win_dev_doctor.mcp_setup.resolve_client_path", lambda client_id: config)

    status, detail = inspect_client_config("cursor")

    assert status == "valid"
    assert "1 server entries" in detail


def test_inspect_client_config_reports_duplicate_toml_entries(tmp_path: Path, monkeypatch) -> None:
    from win_dev_doctor.mcp_setup import inspect_client_config

    config = tmp_path / "mcp.toml"
    config.write_text(
        '[mcpServers.alpha]\ncommand = "one"\n[mcpServers.alpha]\ncommand = "two"\n',
        encoding="utf-8",
    )
    monkeypatch.setattr("win_dev_doctor.mcp_setup.resolve_client_path", lambda client_id: config)

    status, detail = inspect_client_config("cursor")

    assert status == "error"
    assert "Invalid config syntax" in detail



def test_inspect_client_config_accepts_empty_file(tmp_path: Path, monkeypatch) -> None:
    from win_dev_doctor.mcp_setup import inspect_client_config

    config = tmp_path / "mcp.json"
    config.write_text("", encoding="utf-8")
    monkeypatch.setattr("win_dev_doctor.mcp_setup.resolve_client_path", lambda client_id: config)

    status, detail = inspect_client_config("cursor")

    assert status == "valid"
    assert "0 server entries" in detail


def test_inspect_zed_config_accepts_jsonc_comments_and_trailing_commas(
    tmp_path: Path, monkeypatch
) -> None:
    from win_dev_doctor.mcp_setup import inspect_client_config

    config = tmp_path / "settings.json"
    config.write_text(
        '{\n  // local MCP servers\n  "context_servers": {\n'
        '    "one": {"command": "uvx",},\n  },\n}\n',
        encoding="utf-8",
    )
    monkeypatch.setattr("win_dev_doctor.mcp_setup.resolve_client_path", lambda client_id: config)

    status, detail = inspect_client_config("zed")

    assert status == "valid"
    assert "1 server entries" in detail
