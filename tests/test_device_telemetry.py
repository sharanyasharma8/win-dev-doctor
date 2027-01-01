"""Tests for Windows telemetry parsing and privacy boundaries."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from win_dev_doctor import telemetry


TRACE = """<?xml version="1.0"?>
<Events xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <Event>
    <System>
      <Provider Name="Microsoft-Windows-Kernel-PnP" />
      <EventID>219</EventID>
      <TimeCreated SystemTime="2026-01-01T00:00:00.000Z" />
      <Execution ProcessID="4" ThreadID="8" />
    </System>
    <EventData><Data Name="DeviceInstanceId">PRIVATE-DEVICE-ID</Data></EventData>
  </Event>
  <Event>
    <System>
      <Provider Name="Microsoft-Windows-Kernel-Power" />
      <EventID>41</EventID>
      <TimeCreated SystemTime="2026-01-01T00:00:10.000Z" />
      <Execution ProcessID="4" ThreadID="9" />
    </System>
  </Event>
  <Event>
    <System>
      <Provider Name="Microsoft-Windows-WHEA-Logger" />
      <EventID>17</EventID>
    </System>
  </Event>
  <Event>
    <System>
      <Provider Name="Example-Provider" />
      <EventID>3</EventID>
    </System>
  </Event>
</Events>
"""


def test_parse_tracerpt_xml_returns_metadata_not_raw_payload() -> None:
    events = telemetry.parse_tracerpt_xml(TRACE)
    assert len(events) == 4
    assert events[0]["provider"] == "Microsoft-Windows-Kernel-PnP"
    assert events[0]["category"] == "driver"
    assert events[1]["category"] == "power"
    assert events[2]["category"] == "reliability"
    assert "PRIVATE-DEVICE-ID" not in json.dumps(events)
    assert "DeviceInstanceId" not in json.dumps(events)


def test_summarize_events_counts_provider_and_category() -> None:
    summary = telemetry.summarize_events(telemetry.parse_tracerpt_xml(TRACE))
    assert summary["events_total"] == 4
    assert summary["category_counts"] == {
        "driver": 1,
        "power": 1,
        "reliability": 1,
        "other": 1,
    }
    assert summary["trace_duration_seconds"] == 10


def test_invalid_trace_raises_actionable_error() -> None:
    with pytest.raises(telemetry.TelemetryError, match="could not be parsed"):
        telemetry.parse_tracerpt_xml("<broken>")


def test_stable_device_id_is_random_and_persistent(tmp_path: Path) -> None:
    store = tmp_path / "device-id"
    first = telemetry._stable_device_id(store)
    second = telemetry._stable_device_id(store)
    assert first == second
    assert len(first) == 36


def test_non_windows_collection_is_rejected(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(telemetry.sys, "platform", "linux")
    with pytest.raises(telemetry.TelemetryError, match="native Windows"):
        telemetry.collect_report(tmp_path)


def test_reliability_counts_use_diagnostic_event_ids() -> None:
    events = [
        {"provider": "Application Error", "event_id": 1000},
        {"provider": "Application Error", "event_id": 1001},
        {"provider": "Application Hang", "event_id": 1002},
        {"provider": "Microsoft-Windows-Kernel-Power", "event_id": 41},
        {"provider": "Microsoft-Windows-Kernel-Power", "event_id": 42},
        {"provider": "EventLog", "event_id": 6008},
        {"provider": "Microsoft-Windows-Kernel-PnP", "event_id": 219},
        {"provider": "Microsoft-Windows-DriverFrameworks-UserMode", "event_id": 10110},
        {"provider": "Microsoft-Windows-WHEA-Logger", "event_id": 17},
    ]
    counts = telemetry._reliability_counts(events)
    assert counts == {
        "crash_count": 1,
        "app_hang_count": 1,
        "unexpected_shutdown_count": 2,
        "driver_error_count": 2,
        "whea_error_count": 1,
    }


def test_upload_rejects_non_loopback_http() -> None:
    with pytest.raises(telemetry.TelemetryError, match="requires HTTPS"):
        telemetry.upload_report({}, "http://example.com/reports", "test-key")


def test_parse_tracerpt_xml_accepts_utf16_event_log_output() -> None:
    events = telemetry.parse_tracerpt_xml(TRACE.encode("utf-16"))
    assert len(events) == 4
    assert events[0]["category"] == "driver"
