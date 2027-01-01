from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from win_dev_doctor import performance
from win_dev_doctor.performance import (
    AnalysisError,
    analyze_wpa_exports,
    compare_performance_runs,
    compare_power_runs,
    sample_power_state,
    capture_energy_report,
)


def write_csv(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path


def test_analyze_wpa_exports_finds_cpu_and_disk_hotspots(tmp_path: Path) -> None:
    cpu_text = """Process,Weight (ms)
chrome.exe,32000
System,4000
explorer.exe,1000
"""
    disk_text = """Process,Response Time (ms),Service Time (ms),Size (MB)
chrome.exe,120,20,10
System,80,12,4
chrome.exe,15,4,2
"""
    cpu = write_csv(tmp_path / "cpu.csv", cpu_text)
    disk = write_csv(tmp_path / "disk.csv", disk_text)

    result = analyze_wpa_exports(
        cpu_csv=cpu,
        disk_csv=disk,
        duration_seconds=30,
        scenario="browser-startup",
    )

    assert result["cpu"]["top_processes"][0]["process"] == "chrome.exe"
    assert result["disk"]["p95_response_ms"] == 120
    finding_types = {item["type"] for item in result["findings"]}
    assert finding_types == {"process_cpu_hotspot", "disk_latency"}


def test_analyze_wpa_exports_can_flag_driver_module(tmp_path: Path) -> None:
    cpu = write_csv(
        tmp_path / "cpu.csv",
        "Process,CPU Usage (ms)\nSystem,1000\n",
    )
    disk = write_csv(
        tmp_path / "disk.csv",
        "Process,Response Time (ms),Service Time (ms)\nSystem,5,2\n",
    )
    driver = write_csv(
        tmp_path / "driver.csv",
        "Module,CPU Usage (ms)\nexample.sys,900\nother.sys,100\n",
    )
    result = analyze_wpa_exports(
        cpu_csv=cpu,
        disk_csv=disk,
        driver_csv=driver,
        duration_seconds=10,
        scenario="resume",
    )
    assert result["drivers"]["top_modules"][0]["module"] == "example.sys"
    finding_types = {item["type"] for item in result["findings"]}
    assert "driver_cpu_hotspot" in finding_types


def test_wpa_analysis_rejects_missing_required_columns(tmp_path: Path) -> None:
    cpu = write_csv(
        tmp_path / "cpu.csv",
        "Process,Duration\napp.exe,12\n",
    )
    disk = write_csv(
        tmp_path / "disk.csv",
        "Process,Response Time (ms),Service Time (ms)\napp.exe,12,4\n",
    )
    with pytest.raises(AnalysisError, match="Missing expected WPA column"):
        analyze_wpa_exports(
            cpu_csv=cpu,
            disk_csv=disk,
            duration_seconds=10,
            scenario="startup",
        )


def test_performance_comparison_requires_same_scenario() -> None:
    before = {"scenario": "startup", "cpu": {}, "disk": {}}
    after = {"scenario": "resume", "cpu": {}, "disk": {}}
    with pytest.raises(AnalysisError, match="same scenario"):
        compare_performance_runs(before, after)


def test_performance_comparison_reports_reduction() -> None:
    before = {
        "scenario": "startup",
        "cpu": {"cpu_ms_per_second": 500.0},
        "disk": {"p95_response_ms": 100.0},
    }
    after = {
        "scenario": "startup",
        "cpu": {"cpu_ms_per_second": 350.0},
        "disk": {"p95_response_ms": 40.0},
    }
    result = compare_performance_runs(before, after)
    assert result["cpu_ms_per_second"]["reduction_percent"] == 30.0
    assert result["disk_p95_response_ms"]["reduction_percent"] == 60.0


def test_power_comparison_rejects_ac_runs() -> None:
    before = {
        "scenario": "idle",
        "ac_connected_during_sample": True,
        "discharging_observed": True,
        "duration_seconds": 300,
        "average_draw_mw_from_capacity_delta": 5000,
    }
    after = {
        "scenario": "idle",
        "ac_connected_during_sample": False,
        "discharging_observed": True,
        "duration_seconds": 300,
        "average_draw_mw_from_capacity_delta": 4000,
    }
    with pytest.raises(AnalysisError, match="battery-powered"):
        compare_power_runs(before, after)


def test_power_comparison_calculates_reduction() -> None:
    before = {
        "scenario": "video-playback",
        "ac_connected_during_sample": False,
        "discharging_observed": True,
        "duration_seconds": 300,
        "average_draw_mw_from_capacity_delta": 12000,
    }
    after = {
        "scenario": "video-playback",
        "ac_connected_during_sample": False,
        "discharging_observed": True,
        "duration_seconds": 300,
        "average_draw_mw_from_capacity_delta": 9000,
    }
    result = compare_power_runs(before, after)
    assert result["reduction_percent"] == 25.0



def test_power_comparison_requires_active_discharge() -> None:
    before = {
        "scenario": "video-playback",
        "ac_connected_during_sample": False,
        "discharging_observed": False,
        "duration_seconds": 300,
        "average_draw_mw_from_capacity_delta": 12000,
    }
    after = {
        "scenario": "video-playback",
        "ac_connected_during_sample": False,
        "discharging_observed": True,
        "duration_seconds": 300,
        "average_draw_mw_from_capacity_delta": 9000,
    }
    with pytest.raises(AnalysisError, match="active battery discharge"):
        compare_power_runs(before, after)


def test_power_comparison_requires_comparable_durations() -> None:
    before = {
        "scenario": "video-playback",
        "ac_connected_during_sample": False,
        "discharging_observed": True,
        "duration_seconds": 300,
        "average_draw_mw_from_capacity_delta": 12000,
    }
    after = {
        "scenario": "video-playback",
        "ac_connected_during_sample": False,
        "discharging_observed": True,
        "duration_seconds": 500,
        "average_draw_mw_from_capacity_delta": 9000,
    }
    with pytest.raises(AnalysisError, match="comparable measurement durations"):
        compare_power_runs(before, after)



def test_analyze_wpa_dpc_isr_export_flags_driver_duration(tmp_path: Path) -> None:
    cpu = write_csv(
        tmp_path / "cpu.csv",
        "Process,Weight (ms)\nSystem,1000\n",
    )
    disk = write_csv(
        tmp_path / "disk.csv",
        "Process,Response Time (ms),Service Time (ms)\nSystem,5,2\n",
    )
    dpc_isr = write_csv(
        tmp_path / "dpc-isr.csv",
        "Module,Function,Duration (ms)\nexample.sys,Dispatch,20\nother.sys,Dispatch,2\n",
    )

    result = analyze_wpa_exports(
        cpu_csv=cpu,
        disk_csv=disk,
        driver_csv=dpc_isr,
        duration_seconds=10,
        scenario="network-resume",
    )

    assert result["drivers"]["metric"] == "dpc_isr_duration"
    assert result["drivers"]["top_modules"][0]["module"] == "example.sys"
    assert result["drivers"]["top_functions"][0]["function"] == "Dispatch"
    findings = {item["type"] for item in result["findings"]}
    assert "driver_dpc_isr_hotspot" in findings



def test_sample_power_state_calculates_battery_draw(monkeypatch, tmp_path: Path) -> None:
    samples = [
        {
            "elapsed_seconds": 0,
            "remaining_capacity_mwh": 50000,
            "discharge_rate_mw": 12000,
            "ac_connected": False,
            "discharging": True,
        },
        {
            "elapsed_seconds": 30,
            "remaining_capacity_mwh": 49800,
            "discharge_rate_mw": 10000,
            "ac_connected": False,
            "discharging": True,
        },
        {
            "elapsed_seconds": 60,
            "remaining_capacity_mwh": 49600,
            "discharge_rate_mw": 11000,
            "ac_connected": False,
            "discharging": True,
        },
    ]
    monkeypatch.setattr(performance.sys, "platform", "win32")
    monkeypatch.setattr(
        performance.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=json.dumps(samples),
            stderr="",
        ),
    )

    result = sample_power_state(
        duration_seconds=60,
        interval_seconds=30,
        scenario="video-playback",
    )

    assert result["duration_seconds"] == 60
    assert result["average_draw_mw_from_capacity_delta"] == 24000
    assert result["median_reported_discharge_rate_mw"] == 11000
    assert result["discharging_observed"] is True
    assert result["ac_connected_during_sample"] is False


def test_sample_power_state_rejects_missing_battery_data(monkeypatch) -> None:
    monkeypatch.setattr(performance.sys, "platform", "win32")
    monkeypatch.setattr(
        performance.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout="[]",
            stderr="",
        ),
    )

    with pytest.raises(AnalysisError, match="not available for at least two samples"):
        sample_power_state(
            duration_seconds=60,
            interval_seconds=30,
            scenario="idle",
        )


def test_capture_energy_report_extracts_warning_rows(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(performance.sys, "platform", "win32")

    def fake_run(args, **kwargs):
        output_path = Path(args[args.index("/output") + 1])
        output_path.write_text(
            "<table><tr><td>Warning</td><td>USB selective suspend</td></tr>"
            "<tr><td>Information</td><td>Normal</td></tr></table>",
            encoding="utf-8",
        )
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(performance.subprocess, "run", fake_run)

    result = capture_energy_report(tmp_path, duration_seconds=10)

    assert result["report_file"] == "powercfg-energy-report.html"
    assert result["issues"] == ["Warning | USB selective suspend"]
