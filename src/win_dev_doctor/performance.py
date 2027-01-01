"""Analyse WPA exports and compare controlled Windows performance and power runs."""

from __future__ import annotations

import argparse
import csv
import json
import math
import re
import statistics
import subprocess
import sys
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Any


class AnalysisError(RuntimeError):
    """Raised when an exported trace or measurement cannot be analysed."""


def _key(value: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", value.casefold())


def _number(value: Any) -> float | None:
    if value is None:
        return None
    cleaned = str(value).strip().replace(",", "")
    if not cleaned or cleaned in {"-", "—", "N/A", "n/a"}:
        return None
    match = re.search(r"-?\d+(?:\.\d+)?", cleaned)
    if not match:
        return None
    try:
        number = float(match.group())
    except ValueError:
        return None
    return number if math.isfinite(number) and number >= 0 else None


def _read_csv(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        raise AnalysisError(f"CSV export does not exist: {path}")
    for encoding in ("utf-8-sig", "utf-16", "cp1252"):
        try:
            with path.open("r", encoding=encoding, newline="") as handle:
                reader = csv.DictReader(handle)
                rows = list(reader)
                if reader.fieldnames:
                    return rows
        except UnicodeError:
            continue
        except OSError as exc:
            raise AnalysisError(f"Could not read CSV export: {type(exc).__name__}") from exc
    raise AnalysisError(f"Could not decode CSV export: {path.name}")


def _column(rows: list[dict[str, str]], candidates: tuple[str, ...]) -> str:
    if not rows:
        raise AnalysisError("The WPA export contains no data rows.")
    names = list(rows[0])
    by_key = {_key(name): name for name in names}
    for candidate in candidates:
        found = by_key.get(_key(candidate))
        if found:
            return found
    raise AnalysisError(
        "Missing expected WPA column. Expected one of: " + ", ".join(candidates)
    )


def _percentile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    index = max(0, math.ceil(percentile * len(ordered)) - 1)
    return round(ordered[index], 3)


def _cpu_summary(rows: list[dict[str, str]], duration_seconds: int) -> dict[str, Any]:
    process_col = _column(rows, ("Process", "Process Name", "Image", "Name"))
    cpu_col = _column(
        rows,
        (
            "CPU Usage (ms)",
            "Weight (ms)",
            "Inclusive CPU (ms)",
            "Total CPU Time (ms)",
            "CPU (ms)",
        ),
    )
    totals: dict[str, float] = {}
    for row in rows:
        process = (row.get(process_col) or "Unknown").strip() or "Unknown"
        cpu_ms = _number(row.get(cpu_col))
        if cpu_ms is not None:
            totals[process] = totals.get(process, 0.0) + cpu_ms

    total_cpu_ms = sum(totals.values())
    top = sorted(totals.items(), key=lambda item: item[1], reverse=True)[:10]
    return {
        "source_rows": len(rows),
        "total_cpu_ms": round(total_cpu_ms, 3),
        "cpu_ms_per_second": round(total_cpu_ms / duration_seconds, 3),
        "top_processes": [
            {
                "process": process,
                "cpu_ms": round(cpu_ms, 3),
                "share_percent": round(cpu_ms / total_cpu_ms * 100, 2) if total_cpu_ms else 0.0,
                "one_logical_cpu_percent": round(cpu_ms / (duration_seconds * 1000) * 100, 2),
            }
            for process, cpu_ms in top
        ],
    }


def _disk_summary(rows: list[dict[str, str]]) -> dict[str, Any]:
    response_col = _column(
        rows,
        ("Response Time (ms)", "Disk Response Time (ms)", "I/O Response Time (ms)"),
    )
    service_col = _column(
        rows,
        ("Service Time (ms)", "Disk Service Time (ms)", "I/O Service Time (ms)"),
    )
    process_col = _column(rows, ("Process", "Process Name", "Image", "Name"))
    response = [value for row in rows if (value := _number(row.get(response_col))) is not None]
    service = [value for row in rows if (value := _number(row.get(service_col))) is not None]
    process_bytes: dict[str, int] = {}
    size_col = next(
        (
            name
            for name in rows[0]
            if _key(name) in {
                _key("Size (MB)"),
                _key("I/O Size (MB)"),
                _key("Transfer Size (MB)"),
            }
        ),
        None,
    )
    for row in rows:
        process = (row.get(process_col) or "Unknown").strip() or "Unknown"
        size_mb = _number(row.get(size_col)) if size_col else None
        if size_mb is not None:
            process_bytes[process] = process_bytes.get(process, 0) + round(size_mb * 1024 * 1024)

    return {
        "source_rows": len(rows),
        "operations_with_response_time": len(response),
        "p50_response_ms": _percentile(response, 0.50),
        "p95_response_ms": _percentile(response, 0.95),
        "p95_service_ms": _percentile(service, 0.95),
        "total_transfer_bytes": sum(process_bytes.values()),
        "top_transfer_processes": [
            {"process": process, "bytes": size}
            for process, size in sorted(
                process_bytes.items(), key=lambda item: item[1], reverse=True
            )[:10]
        ],
    }


def _driver_summary(rows: list[dict[str, str]], duration_seconds: int) -> dict[str, Any]:
    module_col = _column(rows, ("Module", "Driver", "Image", "Module Name", "Name"))
    try:
        measure_col = _column(
            rows,
            (
                "CPU Usage (ms)",
                "Weight (ms)",
                "Inclusive CPU (ms)",
                "Total CPU Time (ms)",
                "CPU (ms)",
            ),
        )
        measure_kind = "cpu_time"
    except AnalysisError:
        measure_col = _column(
            rows,
            (
                "DPC/ISR Duration (ms)",
                "Inclusive Duration (ms)",
                "Duration (ms)",
            ),
        )
        measure_kind = "dpc_isr_duration"

    function_col = next(
        (name for name in rows[0] if _key(name) in {_key("Function"), _key("Routine")}),
        None,
    )
    module_totals: dict[str, float] = {}
    function_totals: dict[tuple[str, str], float] = {}
    for row in rows:
        module = (row.get(module_col) or "Unknown").strip() or "Unknown"
        value = _number(row.get(measure_col))
        if value is None:
            continue
        module_totals[module] = module_totals.get(module, 0.0) + value
        if function_col:
            function = (row.get(function_col) or "Unknown").strip() or "Unknown"
            key = (module, function)
            function_totals[key] = function_totals.get(key, 0.0) + value

    total = sum(module_totals.values())
    top_modules = []
    for module, value in sorted(
        module_totals.items(), key=lambda item: item[1], reverse=True
    )[:10]:
        row = {
            "module": module,
            "value_ms": round(value, 3),
            "share_percent": round(value / total * 100, 2) if total else 0.0,
        }
        if measure_kind == "cpu_time":
            row["cpu_ms"] = round(value, 3)
            row["one_logical_cpu_percent"] = round(
                value / (duration_seconds * 1000) * 100, 2
            )
        else:
            row["duration_ms"] = round(value, 3)
        top_modules.append(row)

    return {
        "source_rows": len(rows),
        "metric": measure_kind,
        "total_metric_ms": round(total, 3),
        "total_cpu_ms": round(total, 3) if measure_kind == "cpu_time" else None,
        "total_dpc_isr_duration_ms": (
            round(total, 3) if measure_kind == "dpc_isr_duration" else None
        ),
        "top_modules": top_modules,
        "top_functions": [
            {
                "module": module,
                "function": function,
                "value_ms": round(value, 3),
                "share_percent": round(value / total * 100, 2) if total else 0.0,
            }
            for (module, function), value in sorted(
                function_totals.items(), key=lambda item: item[1], reverse=True
            )[:10]
        ],
    }

def analyze_wpa_exports(
    *,
    cpu_csv: Path,
    disk_csv: Path,
    duration_seconds: int,
    scenario: str,
    driver_csv: Path | None = None,
) -> dict[str, Any]:
    """Analyse tables exported from WPA; this does not replace WPA stack inspection."""
    if not 1 <= duration_seconds <= 86_400:
        raise AnalysisError("Trace duration must be between 1 and 86400 seconds.")
    if not scenario.strip() or len(scenario) > 120:
        raise AnalysisError("Provide a workload scenario label between 1 and 120 characters.")

    cpu = _cpu_summary(_read_csv(cpu_csv), duration_seconds)
    disk = _disk_summary(_read_csv(disk_csv))
    drivers = _driver_summary(_read_csv(driver_csv), duration_seconds) if driver_csv else None
    findings: list[dict[str, Any]] = []

    for process in cpu["top_processes"][:3]:
        if process["one_logical_cpu_percent"] >= 50:
            findings.append(
                {
                    "type": "process_cpu_hotspot",
                    "subject": process["process"],
                    "severity": "investigate",
                    "evidence": {
                        "one_logical_cpu_percent": process["one_logical_cpu_percent"],
                        "share_percent": process["share_percent"],
                    },
                    "interpretation": (
                        "The process consumed a substantial share of one logical CPU "
                        "during this trace."
                    ),
                }
            )

    p95_response = disk["p95_response_ms"]
    if p95_response is not None and p95_response >= 50:
        findings.append(
            {
                "type": "disk_latency",
                "subject": "storage workload",
                "severity": "investigate",
                "evidence": {
                    "p95_response_ms": p95_response,
                    "p50_response_ms": disk["p50_response_ms"],
                    "operations": disk["operations_with_response_time"],
                },
                "interpretation": (
                    "Disk response latency is elevated in this export; correlate the "
                    "interval with the blocked process and disk activity in WPA."
                ),
            }
        )

    if drivers:
        for module in drivers["top_modules"][:3]:
            if not module["module"].casefold().endswith(".sys"):
                continue
            if drivers["metric"] == "cpu_time" and module["share_percent"] >= 15:
                findings.append(
                    {
                        "type": "driver_cpu_hotspot",
                        "subject": module["module"],
                        "severity": "investigate",
                        "evidence": {
                            "cpu_ms": module["cpu_ms"],
                            "share_percent": module["share_percent"],
                        },
                        "interpretation": (
                            "The driver module has a notable share of the exported CPU "
                            "activity; inspect DPC/ISR and call stacks before assigning cause."
                        ),
                    }
                )
            elif (
                drivers["metric"] == "dpc_isr_duration"
                and module["share_percent"] >= 10
                and module["duration_ms"] >= 5
            ):
                findings.append(
                    {
                        "type": "driver_dpc_isr_hotspot",
                        "subject": module["module"],
                        "severity": "investigate",
                        "evidence": {
                            "dpc_isr_duration_ms": module["duration_ms"],
                            "share_percent": module["share_percent"],
                        },
                        "interpretation": (
                            "The driver module accounts for a notable share of exported "
                            "DPC/ISR duration; inspect the affected time range and stacks in WPA."
                        ),
                    }
                )

    return {
        "analysis_version": "1.0",
        "scenario": scenario.strip(),
        "trace_duration_seconds": duration_seconds,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "cpu": cpu,
        "disk": disk,
        "drivers": drivers,
        "findings": findings,
        "limitations": [
            "WPA CSV summaries do not preserve full call-stack context or event timing.",
            "A hotspot is an investigation lead, not proof that the process or driver " +
            "caused the user-visible problem.",
            "Compare traces captured with the same workload, profile, power state " +
            "and analysis-table configuration.",
        ],
    }


def compare_performance_runs(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    if before.get("scenario") != after.get("scenario"):
        raise AnalysisError("Before and after runs must use the same scenario label.")

    def reduction(old: float | None, new: float | None) -> dict[str, float | None]:
        if old is None or new is None:
            return {"before": old, "after": new, "reduction_percent": None}
        return {
            "before": old,
            "after": new,
            "reduction_percent": round((old - new) / old * 100, 2) if old > 0 else None,
        }

    return {
        "scenario": before["scenario"],
        "cpu_ms_per_second": reduction(
            before.get("cpu", {}).get("cpu_ms_per_second"),
            after.get("cpu", {}).get("cpu_ms_per_second"),
        ),
        "disk_p95_response_ms": reduction(
            before.get("disk", {}).get("p95_response_ms"),
            after.get("disk", {}).get("p95_response_ms"),
        ),
        "interpretation": (
            "Positive reduction means the measured value decreased. Treat the difference "
            "as an improvement only when the workload and capture conditions were comparable."
        ),
    }


class _EnergyRows(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.rows: list[list[str]] = []
        self._in_row = False
        self._in_cell = False
        self._cells: list[str] = []
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "tr":
            self._in_row = True
            self._cells = []
        elif tag in {"td", "th"} and self._in_row:
            self._in_cell = True
            self._text = []

    def handle_data(self, data: str) -> None:
        if self._in_cell:
            self._text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag in {"td", "th"} and self._in_cell:
            self._cells.append(" ".join(" ".join(self._text).split()))
            self._in_cell = False
        elif tag == "tr" and self._in_row:
            if any(self._cells):
                self.rows.append(self._cells)
            self._in_row = False


def capture_energy_report(output_dir: Path, duration_seconds: int = 60) -> dict[str, Any]:
    if sys.platform != "win32":
        raise AnalysisError("powercfg energy diagnostics are available only on Windows.")
    if not 1 <= duration_seconds <= 300:
        raise AnalysisError("Energy diagnostic duration must be between 1 and 300 seconds.")
    output_dir.mkdir(parents=True, exist_ok=True)
    target = output_dir / "powercfg-energy-report.html"
    try:
        result = subprocess.run(
            ["powercfg", "/energy", "/duration", str(duration_seconds), "/output", str(target)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=duration_seconds + 90,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise AnalysisError(f"Could not run powercfg: {type(exc).__name__}") from exc
    if result.returncode != 0 or not target.is_file():
        detail = (result.stderr or result.stdout or "").strip()[:300]
        raise AnalysisError(f"powercfg energy report failed: {detail or result.returncode}")

    parser = _EnergyRows()
    parser.feed(target.read_text(encoding="utf-8", errors="replace"))
    issues = []
    for row in parser.rows:
        joined = " | ".join(cell for cell in row if cell)
        if re.search(r"\b(error|warning)\b", joined, flags=re.IGNORECASE):
            issues.append(joined[:600])
    return {
        "report_file": target.name,
        "duration_seconds": duration_seconds,
        "issues": issues[:50],
        "issue_rows_scanned": len(issues),
        "note": (
            "Review the saved HTML report for full context; this parser only extracts "
            "rows visibly labelled Error or Warning."
        ),
    }


def sample_power_state(
    *,
    duration_seconds: int = 300,
    interval_seconds: int = 10,
    scenario: str,
) -> dict[str, Any]:
    if sys.platform != "win32":
        raise AnalysisError("Battery sampling is available only on Windows.")
    if not 30 <= duration_seconds <= 3600:
        raise AnalysisError("Power sample duration must be between 30 and 3600 seconds.")
    if not 5 <= interval_seconds <= 60 or interval_seconds >= duration_seconds:
        raise AnalysisError("Sample interval must be 5-60 seconds and shorter than the duration.")
    if not scenario.strip() or len(scenario) > 120:
        raise AnalysisError("Provide a workload scenario label between 1 and 120 characters.")

    script = (
        "$ErrorActionPreference = 'Stop'; $samples = @(); "
        f"for ($elapsed = 0; $elapsed -le {duration_seconds}; $elapsed += {interval_seconds}) {{ "
        "$items = @(Get-CimInstance -Namespace root/wmi " +
        "-ClassName BatteryStatus -ErrorAction SilentlyContinue); "
        "$remaining = ($items | Measure-Object -Property RemainingCapacity -Sum).Sum; "
        "$rate = ($items | Measure-Object -Property DischargeRate -Sum).Sum; "
        "$online = @($items | Where-Object { $_.PowerOnline -eq $true }).Count -gt 0; "
        "$discharging = @($items | Where-Object { $_.Discharging -eq $true }).Count -gt 0; "
        "$samples += [pscustomobject]@{elapsed_seconds=$elapsed; " +
        "sampled_at=(Get-Date).ToUniversalTime().ToString('o'); "
        "remaining_capacity_mwh=$remaining; discharge_rate_mw=$rate; " +
        "ac_connected=$online; discharging=$discharging}; "
        f"if ($elapsed -lt {duration_seconds}) {{ Start-Sleep -Seconds {interval_seconds} }} "
        "}; ConvertTo-Json -InputObject @($samples) -Depth 4 -Compress"
    )
    result = None
    last_error = ""
    for executable in ("pwsh", "powershell"):
        try:
            result = subprocess.run(
                [executable, "-NoProfile", "-NonInteractive", "-Command", script],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=duration_seconds + 60,
                check=False,
            )
            if result.returncode == 0:
                break
            last_error = result.stderr.strip()[:300]
        except (OSError, subprocess.SubprocessError) as exc:
            last_error = type(exc).__name__
    if result is None or result.returncode != 0:
        raise AnalysisError(f"PowerShell sampling failed: {last_error}")
    try:
        samples = json.loads(result.stdout)
    except json.JSONDecodeError as exc:
        raise AnalysisError("PowerShell returned invalid battery sample JSON.") from exc
    if isinstance(samples, dict):
        samples = [samples]
    valid = [
        sample
        for sample in samples
        if isinstance(sample, dict)
        and isinstance(sample.get("remaining_capacity_mwh"), (int, float))
    ]
    if len(valid) < 2:
        raise AnalysisError("Battery capacity was not available for at least two samples.")

    start = valid[0]
    end = valid[-1]
    elapsed = max(
        1,
        int(end.get("elapsed_seconds", 0)) - int(start.get("elapsed_seconds", 0)),
    )
    start_capacity = float(start["remaining_capacity_mwh"])
    end_capacity = float(end["remaining_capacity_mwh"])
    rates = [
        float(sample["discharge_rate_mw"])
        for sample in valid
        if isinstance(sample.get("discharge_rate_mw"), (int, float))
        and sample["discharge_rate_mw"] > 0
    ]
    ac_connected = any(
        sample.get("ac_connected") is True for sample in samples if isinstance(sample, dict)
    )
    average_draw = max(0.0, (start_capacity - end_capacity) * 3600 / elapsed)
    return {
        "measurement_version": "1.0",
        "scenario": scenario.strip(),
        "duration_seconds": elapsed,
        "sample_count": len(samples),
        "valid_capacity_samples": len(valid),
        "ac_connected_during_sample": ac_connected,
        "discharging_observed": any(
            sample.get("discharging") is True
            for sample in samples if isinstance(sample, dict)
        ),
        "start_remaining_capacity_mwh": round(start_capacity, 2),
        "end_remaining_capacity_mwh": round(end_capacity, 2),
        "average_draw_mw_from_capacity_delta": round(average_draw, 2),
        "median_reported_discharge_rate_mw": (
            round(statistics.median(rates), 2) if rates else None
        ),
        "limitations": [
            "Use only battery-powered runs with the same workload, brightness, " +
            "power scheme and background conditions.",
            "WMI battery measurements are hardware-dependent; this is a controlled " +
            "comparison signal, not a laboratory power measurement.",
        ],
    }


def compare_power_runs(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    if before.get("scenario") != after.get("scenario"):
        raise AnalysisError("Before and after runs must use the same scenario label.")
    if before.get("ac_connected_during_sample") or after.get("ac_connected_during_sample"):
        raise AnalysisError("Both power runs must be battery-powered.")
    if not before.get("discharging_observed") or not after.get("discharging_observed"):
        raise AnalysisError("Both power runs must record active battery discharge.")
    before_duration = before.get("duration_seconds")
    after_duration = after.get("duration_seconds")
    if (
        isinstance(before_duration, (int, float))
        and isinstance(after_duration, (int, float))
        and abs(before_duration - after_duration) > max(30, before_duration * 0.1)
    ):
        raise AnalysisError("Power runs must have comparable measurement durations.")
    old = before.get("average_draw_mw_from_capacity_delta")
    new = after.get("average_draw_mw_from_capacity_delta")
    if (
        not isinstance(old, (int, float))
        or not isinstance(new, (int, float))
        or old <= 0
        or new <= 0
    ):
        raise AnalysisError("Both runs need measurable positive battery-draw values.")
    return {
        "scenario": before["scenario"],
        "before_average_draw_mw": old,
        "after_average_draw_mw": new,
        "reduction_percent": round((old - new) / old * 100, 2),
        "interpretation": (
            "A positive reduction indicates lower measured draw in the second run; "
            "repeat the scenario to check variance before attributing the change to an optimization."
        ),
    }


def _load_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AnalysisError(
            f"Could not read JSON input {path.name}: {type(exc).__name__}"
        ) from exc
    if not isinstance(value, dict):
        raise AnalysisError(f"Expected a JSON object in {path.name}.")
    return value


def _write_result(value: dict[str, Any], target: Path | None) -> None:
    rendered = json.dumps(value, indent=2, sort_keys=True) + "\n"
    if target:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")


def main() -> None:
    parser = argparse.ArgumentParser(prog="wdd-performance")
    sub = parser.add_subparsers(dest="command", required=True)

    analyse = sub.add_parser("analyze-wpa", help="Analyse CSV tables exported from WPA.")
    analyse.add_argument("--cpu-csv", type=Path, required=True)
    analyse.add_argument("--disk-csv", type=Path, required=True)
    analyse.add_argument("--driver-csv", type=Path)
    analyse.add_argument("--duration-seconds", type=int, required=True)
    analyse.add_argument("--scenario", required=True)
    analyse.add_argument("--output", type=Path)

    compare = sub.add_parser("compare", help="Compare before and after WPA analysis JSON.")
    compare.add_argument("before", type=Path)
    compare.add_argument("after", type=Path)
    compare.add_argument("--output", type=Path)

    power = sub.add_parser("sample-power", help="Measure battery discharge during a fixed workload.")
    power.add_argument("--duration-seconds", type=int, default=300)
    power.add_argument("--interval-seconds", type=int, default=10)
    power.add_argument("--scenario", required=True)
    power.add_argument("--output", type=Path)

    power_compare = sub.add_parser("compare-power", help="Compare before and after battery measurements.")
    power_compare.add_argument("before", type=Path)
    power_compare.add_argument("after", type=Path)
    power_compare.add_argument("--output", type=Path)

    energy = sub.add_parser("energy-report", help="Capture a powercfg /energy report.")
    energy.add_argument("--duration-seconds", type=int, default=60)
    energy.add_argument("--output-dir", type=Path, default=Path("power-output"))

    args = parser.parse_args()
    try:
        if args.command == "analyze-wpa":
            result = analyze_wpa_exports(
                cpu_csv=args.cpu_csv,
                disk_csv=args.disk_csv,
                duration_seconds=args.duration_seconds,
                scenario=args.scenario,
                driver_csv=args.driver_csv,
            )
            _write_result(result, args.output)
        elif args.command == "compare":
            _write_result(
                compare_performance_runs(_load_json(args.before), _load_json(args.after)),
                args.output,
            )
        elif args.command == "sample-power":
            _write_result(
                sample_power_state(
                    duration_seconds=args.duration_seconds,
                    interval_seconds=args.interval_seconds,
                    scenario=args.scenario,
                ),
                args.output,
            )
        elif args.command == "compare-power":
            _write_result(
                compare_power_runs(_load_json(args.before), _load_json(args.after)),
                args.output,
            )
        else:
            _write_result(
                capture_energy_report(args.output_dir, args.duration_seconds),
                None,
            )
    except AnalysisError as exc:
        parser.exit(2, f"wdd-performance: {exc}\n")


if __name__ == "__main__":
    main()
