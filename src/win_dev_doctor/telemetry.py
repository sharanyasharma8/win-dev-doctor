"""Collect privacy-conscious Windows device reliability telemetry.

This module deliberately stores aggregate ETW and Event Log metrics rather than
raw event payloads. ETL files remain local unless a user explicitly uploads a
normalised report to a configured endpoint.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from urllib.parse import urlparse
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

_SCHEMA_VERSION = "1.0"
_EVENT_LIMIT = 1000
_PROVIDER_CATEGORIES = {
    "microsoft-windows-kernel-pnp": "driver",
    "microsoft-windows-driverframeworks-usermode": "driver",
    "microsoft-windows-kernel-power": "power",
    "microsoft-windows-kernel-processor-power": "power",
    "microsoft-windows-whea-logger": "reliability",
    "microsoft-windows-wer-systemerrorreporting": "reliability",
    "application error": "reliability",
    "application hang": "reliability",
}
_WPR_PROFILE = re.compile(r"^[A-Za-z0-9_.-]{1,80}$")


class TelemetryError(RuntimeError):
    """Raised when a Windows diagnostic operation cannot complete."""


def _run(
    command: list[str],
    *,
    timeout: int = 30,
    text: bool = True,
) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            check=False,
            timeout=timeout,
            text=text,
            encoding="utf-8" if text else None,
            errors="replace" if text else None,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise TelemetryError(f"Could not run {Path(command[0]).name}: {type(exc).__name__}") from exc
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise TelemetryError(
            f"{Path(command[0]).name} exited with code {result.returncode}: {detail[:300]}"
        )
    return result


def _powershell_json(script: str, *, timeout: int = 30) -> dict[str, Any]:
    executable = shutil.which("pwsh") or shutil.which("powershell")
    if executable is None:
        raise TelemetryError("PowerShell was not found.")
    command = (
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); "
        "$ErrorActionPreference = 'Stop'; "
        + script
    )
    result = _run(
        [executable, "-NoProfile", "-NonInteractive", "-Command", command],
        timeout=timeout,
    )
    try:
        value = json.loads(result.stdout.strip())
    except json.JSONDecodeError as exc:
        raise TelemetryError("PowerShell returned invalid JSON.") from exc
    if not isinstance(value, dict):
        raise TelemetryError("PowerShell returned an unexpected data structure.")
    return value


def _stable_device_id(path: Path | None = None) -> str:
    """Create a random local identifier; do not use serial numbers or MAC addresses."""
    if path is None:
        local_app_data = os.environ.get("LOCALAPPDATA")
        base = Path(local_app_data) if local_app_data else Path.home() / "AppData" / "Local"
        path = base / "win-dev-doctor" / "device-id"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            value = path.read_text(encoding="ascii").strip()
            return str(uuid.UUID(value))
        value = str(uuid.uuid4())
        path.write_text(value + "\n", encoding="ascii")
        return value
    except (OSError, ValueError) as exc:
        raise TelemetryError("Could not read or create the local device identifier.") from exc


def _local_name(element: ElementTree.Element) -> str:
    return element.tag.rsplit("}", 1)[-1]


def _child(parent: ElementTree.Element | None, name: str) -> ElementTree.Element | None:
    if parent is None:
        return None
    return next((item for item in parent if _local_name(item) == name), None)


def _text(parent: ElementTree.Element | None, name: str) -> str | None:
    item = _child(parent, name)
    return item.text.strip() if item is not None and item.text else None


def classify_provider(provider: str) -> str:
    """Map known Windows ETW providers to a small diagnostic category."""
    return _PROVIDER_CATEGORIES.get(provider.casefold(), "other")


def parse_tracerpt_xml(xml_text: str | bytes) -> list[dict[str, Any]]:
    """Parse tracerpt or Event Log XML into metadata-only event records."""
    try:
        source = xml_text.lstrip("\ufeff") if isinstance(xml_text, str) else xml_text
        root = ElementTree.fromstring(source)
    except ElementTree.ParseError as exc:
        raise TelemetryError("The ETW XML could not be parsed.") from exc

    records: list[dict[str, Any]] = []
    for event in (item for item in root.iter() if _local_name(item) == "Event"):
        system = _child(event, "System")
        provider_element = _child(system, "Provider")
        execution = _child(system, "Execution")
        time_created = _child(system, "TimeCreated")
        provider = (
            provider_element.attrib.get("Name", "unknown")
            if provider_element is not None
            else "unknown"
        )
        event_id = _text(system, "EventID")
        if event_id is None:
            continue
        records.append(
            {
                "provider": provider[:160],
                "category": classify_provider(provider),
                "event_id": int(event_id) if event_id.isdigit() else event_id[:32],
                "timestamp": time_created.attrib.get("SystemTime") if time_created is not None else None,
                "process_id": execution.attrib.get("ProcessID") if execution is not None else None,
                "thread_id": execution.attrib.get("ThreadID") if execution is not None else None,
            }
        )
    return records


def summarize_events(events: list[dict[str, Any]], *, duration_seconds: int | None = None) -> dict[str, Any]:
    providers = Counter(str(event.get("provider", "unknown")) for event in events)
    categories = Counter(str(event.get("category", "other")) for event in events)
    timestamps = sorted(
        value for value in (event.get("timestamp") for event in events) if isinstance(value, str)
    )
    duration = duration_seconds
    if duration is None and len(timestamps) >= 2:
        try:
            start = datetime.fromisoformat(timestamps[0].replace("Z", "+00:00"))
            end = datetime.fromisoformat(timestamps[-1].replace("Z", "+00:00"))
            duration = max(0, int((end - start).total_seconds()))
        except ValueError:
            duration = None
    return {
        "events_total": len(events),
        "provider_counts": dict(sorted(providers.items())[:25]),
        "category_counts": {
            name: categories.get(name, 0) for name in ("driver", "power", "reliability", "other")
        },
        "trace_duration_seconds": duration,
    }


def convert_etl_to_xml(etl_path: Path, xml_path: Path) -> None:
    if shutil.which("tracerpt") is None:
        raise TelemetryError("tracerpt.exe was not found; install the Windows Performance Toolkit.")
    _run(
        ["tracerpt", str(etl_path), "-o", str(xml_path), "-of", "XML", "-y"],
        timeout=180,
    )


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_etl(etl_path: Path) -> dict[str, Any]:
    if not etl_path.is_file():
        raise TelemetryError(f"ETL file does not exist: {etl_path}")
    with tempfile.TemporaryDirectory(prefix="wdd-etw-") as directory:
        xml_path = Path(directory) / "trace.xml"
        convert_etl_to_xml(etl_path, xml_path)
        events = parse_tracerpt_xml(xml_path.read_bytes())
    return {"trace_sha256": _sha256_file(etl_path), **summarize_events(events)}


def capture_etw(
    output_dir: Path,
    *,
    duration_seconds: int = 15,
    profile: str = "GeneralProfile",
) -> dict[str, Any]:
    """Capture a WPR trace and return a metadata-only summary."""
    if sys.platform != "win32":
        raise TelemetryError("ETW capture is available only on Windows.")
    if not 1 <= duration_seconds <= 300:
        raise TelemetryError("ETW duration must be between 1 and 300 seconds.")
    if not _WPR_PROFILE.fullmatch(profile):
        raise TelemetryError("WPR profile must contain only letters, numbers, dots, underscores or hyphens.")
    if shutil.which("wpr") is None:
        raise TelemetryError("wpr.exe was not found; install the Windows Performance Toolkit.")

    output_dir.mkdir(parents=True, exist_ok=True)
    etl_path = output_dir / f"trace-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.etl"
    started = False
    try:
        _run(["wpr", "-start", profile, "-filemode"], timeout=30)
        started = True
        time.sleep(duration_seconds)
        _run(["wpr", "-stop", str(etl_path), "win-dev-doctor telemetry capture"], timeout=180)
        started = False
    finally:
        if started:
            try:
                subprocess.run(
                    ["wpr", "-cancel"], capture_output=True, timeout=30, check=False
                )
            except (OSError, subprocess.SubprocessError):
                pass
    summary = parse_etl(etl_path)
    summary["trace_file"] = etl_path.name
    summary["trace_profile"] = profile
    summary["trace_duration_seconds"] = duration_seconds
    return summary


def _collect_inventory() -> dict[str, Any]:
    script = r"""
$computer = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$drivers = @(
  Get-CimInstance Win32_PnPSignedDriver -ErrorAction SilentlyContinue |
  Where-Object { $_.DeviceClass -in @('DISPLAY','SYSTEM','NET','SCSIADAPTER','HDC','USB') } |
  Select-Object -First 200 @{
    Name='name'; Expression={$_.DeviceName}
  }, @{
    Name='device_class'; Expression={$_.DeviceClass}
  }, @{
    Name='provider'; Expression={$_.DriverProviderName}
  }, @{
    Name='version'; Expression={$_.DriverVersion}
  }, @{
    Name='date'; Expression={$_.DriverDate}
  }
)
$batteryStatus = @(
  Get-CimInstance -Namespace root/wmi -ClassName BatteryStatus -ErrorAction SilentlyContinue |
  Select-Object -First 1 PowerOnline, Charging, Discharging, RemainingCapacity, DischargeRate, ChargeRate
)
$batteryStatic = @(
  Get-CimInstance -Namespace root/wmi -ClassName BatteryStaticData -ErrorAction SilentlyContinue |
  Select-Object -First 1 DesignedCapacity
)
$batteryFull = @(
  Get-CimInstance -Namespace root/wmi -ClassName BatteryFullChargedCapacity -ErrorAction SilentlyContinue |
  Select-Object -First 1 FullChargedCapacity
)
$result = [ordered]@{
  device = [ordered]@{
    manufacturer = $computer.Manufacturer
    model = $computer.Model
    os_name = $os.Caption
    os_version = $os.Version
    os_build = $os.BuildNumber
    architecture = $os.OSArchitecture
  }
  drivers = $drivers
  battery_status = $batteryStatus
  battery_static = $batteryStatic
  battery_full = $batteryFull
}
$result | ConvertTo-Json -Depth 6 -Compress
"""
    value = _powershell_json(script, timeout=60)
    device = value.get("device") or {}
    allowed_device = {
        "manufacturer": str(device.get("manufacturer") or "")[:160],
        "model": str(device.get("model") or "")[:160],
        "os_name": str(device.get("os_name") or "")[:160],
        "os_version": str(device.get("os_version") or "")[:80],
        "os_build": str(device.get("os_build") or "")[:40],
        "architecture": str(device.get("architecture") or "")[:40],
    }
    raw_drivers = value.get("drivers") or []
    if isinstance(raw_drivers, dict):
        raw_drivers = [raw_drivers]
    drivers = []
    for driver in raw_drivers[:200]:
        if not isinstance(driver, dict):
            continue
        drivers.append(
            {
                "name": str(driver.get("name") or "")[:200],
                "device_class": str(driver.get("device_class") or "")[:80],
                "provider": str(driver.get("provider") or "")[:160],
                "version": str(driver.get("version") or "")[:80],
                "date": str(driver.get("date") or "")[:40],
            }
        )
    status = value.get("battery_status") or []
    static = value.get("battery_static") or []
    full = value.get("battery_full") or []
    if isinstance(status, dict):
        status = [status]
    if isinstance(static, dict):
        static = [static]
    if isinstance(full, dict):
        full = [full]
    return {
        "device": allowed_device,
        "drivers": drivers,
        "battery_status": status[0] if status else {},
        "battery_static": static[0] if static else {},
        "battery_full": full[0] if full else {},
    }


def _event_log_events(log_name: str, window_hours: int) -> list[dict[str, Any]]:
    window_ms = window_hours * 60 * 60 * 1000
    query = f"*[System[TimeCreated[timediff(@SystemTime) <= {window_ms}]]]"
    result = _run(
        [
            "wevtutil",
            "qe",
            log_name,
            f"/q:{query}",
            "/rd:true",
            "/f:xml",
            "/e:Events",
            f"/c:{_EVENT_LIMIT}",
        ],
        timeout=30,
        text=False,
    )
    return parse_tracerpt_xml(result.stdout)


def _reliability_counts(events: list[dict[str, Any]]) -> dict[str, int]:
    counts = {
        "crash_count": 0,
        "app_hang_count": 0,
        "unexpected_shutdown_count": 0,
        "driver_error_count": 0,
        "whea_error_count": 0,
    }
    for event in events:
        provider = str(event.get("provider", "")).casefold()
        event_id = str(event.get("event_id", ""))
        if provider == "application error" and event_id == "1000":
            counts["crash_count"] += 1
        elif provider == "application hang" and event_id == "1002":
            counts["app_hang_count"] += 1
        elif (
            provider == "microsoft-windows-kernel-power" and event_id == "41"
        ) or (provider == "eventlog" and event_id == "6008"):
            counts["unexpected_shutdown_count"] += 1
        elif (
            provider == "microsoft-windows-kernel-pnp" and event_id == "219"
        ) or (
            provider == "microsoft-windows-driverframeworks-usermode"
            and event_id in {"10110", "10111"}
        ):
            counts["driver_error_count"] += 1
        elif provider == "microsoft-windows-whea-logger" and event_id in {"17", "18", "19", "20"}:
            counts["whea_error_count"] += 1
    return counts


def _reliability_summary(window_hours: int) -> dict[str, Any]:
    all_events: list[dict[str, Any]] = []
    logs_read: list[str] = []
    logs_unavailable: list[str] = []
    for log_name in ("System", "Application"):
        try:
            all_events.extend(_event_log_events(log_name, window_hours))
            logs_read.append(log_name)
        except TelemetryError:
            logs_unavailable.append(log_name)

    return {
        "sample_window_hours": window_hours,
        **_reliability_counts(all_events),
        "events_scanned": len(all_events),
        "logs_read": logs_read,
        "logs_unavailable": logs_unavailable,
    }


def _power_summary(inventory: dict[str, Any]) -> dict[str, Any]:
    try:
        scheme = _run(["powercfg", "/getactivescheme"], timeout=10).stdout.strip()
    except TelemetryError:
        scheme = ""
    status = inventory.get("battery_status") or {}
    static = inventory.get("battery_static") or {}
    full = inventory.get("battery_full") or {}

    def number(value: Any) -> int | None:
        try:
            parsed = int(value)
            return parsed if parsed >= 0 else None
        except (TypeError, ValueError):
            return None

    design_capacity = number(static.get("DesignedCapacity"))
    full_charge_capacity = number(full.get("FullChargedCapacity"))
    remaining_capacity = number(status.get("RemainingCapacity"))
    discharge_rate = number(status.get("DischargeRate"))
    battery_present = (
        design_capacity is not None
        or full_charge_capacity is not None
        or remaining_capacity is not None
    )
    return {
        "battery_present": battery_present,
        "ac_connected": status.get("PowerOnline"),
        "charging": status.get("Charging"),
        "discharging": status.get("Discharging"),
        "design_capacity_mwh": design_capacity,
        "full_charge_capacity_mwh": full_charge_capacity,
        "remaining_capacity_mwh": remaining_capacity,
        "discharge_rate_mw": discharge_rate,
        "active_power_scheme": scheme[:240],
    }


def collect_report(
    output_dir: Path,
    *,
    window_hours: int = 168,
    capture_trace: bool = True,
    etw_duration_seconds: int = 15,
    wpr_profile: str = "GeneralProfile",
) -> tuple[dict[str, Any], Path]:
    if sys.platform != "win32":
        raise TelemetryError("Windows device collection must run on native Windows.")
    if not 1 <= window_hours <= 8760:
        raise TelemetryError("Event window must be between 1 and 8760 hours.")

    output_dir.mkdir(parents=True, exist_ok=True)
    inventory = _collect_inventory()
    report: dict[str, Any] = {
        "schema_version": _SCHEMA_VERSION,
        "report_id": str(uuid.uuid4()),
        "device_id": _stable_device_id(),
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "device": inventory["device"],
        "drivers": inventory["drivers"],
        "reliability": _reliability_summary(window_hours),
        "power": _power_summary(inventory),
        "etw": {
            "trace_profile": None,
            "trace_duration_seconds": None,
            "events_total": 0,
            "provider_counts": {},
            "category_counts": {"driver": 0, "power": 0, "reliability": 0, "other": 0},
            "trace_sha256": None,
            "trace_file": None,
        },
    }
    if capture_trace:
        report["etw"] = capture_etw(
            output_dir,
            duration_seconds=etw_duration_seconds,
            profile=wpr_profile,
        )
    target = output_dir / (
        f"device-report-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-"
        f"{report['report_id'][:8]}.json"
    )
    target.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report, target


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


def upload_report(
    report: dict[str, Any],
    endpoint: str,
    api_key: str,
    *,
    timeout: int = 20,
) -> dict[str, Any]:
    parsed = urlparse(endpoint)
    if not parsed.netloc or parsed.scheme not in {"https", "http"}:
        raise TelemetryError("Telemetry endpoint must be an absolute HTTP(S) URL.")
    if parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "::1", "localhost"}:
        raise TelemetryError("Telemetry upload requires HTTPS except for loopback development.")
    request = urllib.request.Request(
        endpoint,
        data=json.dumps(report, separators=(",", ":")).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-Key": api_key},
        method="POST",
    )
    try:
        opener = urllib.request.build_opener(_NoRedirectHandler)
        with opener.open(request, timeout=timeout) as response:
            body = response.read(65536).decode("utf-8", errors="replace")
    except (OSError, urllib.error.URLError, TimeoutError) as exc:
        raise TelemetryError(f"Telemetry upload failed: {type(exc).__name__}") from exc
    try:
        return json.loads(body)
    except json.JSONDecodeError as exc:
        raise TelemetryError("Telemetry endpoint returned invalid JSON.") from exc


def _main() -> int:
    parser = argparse.ArgumentParser(
        prog="wdd-telemetry",
        description="Collect local Windows device reliability and ETW telemetry.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    collect = subparsers.add_parser("collect", help="Collect a normalised Windows device report.")
    collect.add_argument("--output-dir", type=Path, default=Path("telemetry-output"))
    collect.add_argument("--window-hours", type=int, default=168)
    collect.add_argument("--etw-duration", type=int, default=15)
    collect.add_argument("--wpr-profile", default="GeneralProfile")
    collect.add_argument("--skip-etw", action="store_true")
    collect.add_argument("--endpoint")
    collect.add_argument("--api-key", default=os.environ.get("INTEGRATIONHUB_API_KEY"))

    parse = subparsers.add_parser("parse-etl", help="Convert an existing ETL file to an aggregate summary.")
    parse.add_argument("etl_file", type=Path)
    parse.add_argument("--output", type=Path)

    args = parser.parse_args()
    try:
        if args.command == "parse-etl":
            result = parse_etl(args.etl_file)
            rendered = json.dumps(result, indent=2, sort_keys=True) + "\n"
            if args.output:
                args.output.write_text(rendered, encoding="utf-8")
            else:
                print(rendered, end="")
            return 0

        report, path = collect_report(
            args.output_dir,
            window_hours=args.window_hours,
            capture_trace=not args.skip_etw,
            etw_duration_seconds=args.etw_duration,
            wpr_profile=args.wpr_profile,
        )
        print(f"Saved report: {path}")
        print(
            f"Device: {report['device'].get('manufacturer', '')} "
            f"{report['device'].get('model', '')}".strip()
        )
        print(f"Drivers inventoried: {len(report['drivers'])}")
        print(f"ETW events: {report['etw'].get('events_total', 0)}")
        if args.endpoint:
            if not args.api_key:
                raise TelemetryError("Set --api-key or INTEGRATIONHUB_API_KEY before uploading.")
            response = upload_report(report, args.endpoint, args.api_key)
            print(json.dumps(response, sort_keys=True))
        return 0
    except TelemetryError as exc:
        print(f"Telemetry error: {exc}", file=sys.stderr)
        return 2


def main() -> None:
    raise SystemExit(_main())


if __name__ == "__main__":
    main()
