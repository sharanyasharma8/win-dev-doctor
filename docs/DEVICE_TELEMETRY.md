# Windows device telemetry

This extension adds an opt-in Windows endpoint collector to the win-dev-doctor
fork. It is a local diagnostics tool, not a production fleet agent.

## Collect a report

Run on native Windows in an elevated PowerShell only if the selected WPR profile
requires elevation:

    wdd-telemetry collect --output-dir telemetry-output

The default capture uses the Windows Performance Recorder GeneralProfile for
15 seconds. To collect Event Log, device, driver and power snapshots without
starting a trace:

    wdd-telemetry collect --skip-etw

To change the event lookback or trace duration:

    wdd-telemetry collect --window-hours 168 --etw-duration 30

The report includes:
- A random, locally persisted device UUID (not a hardware serial or MAC address).
- OEM, model and Windows build information.
- A bounded inventory of signed display, system, network, storage and USB drivers.
- Event Log counts for application crashes/hangs, unexpected shutdowns, WHEA
  events and selected Plug and Play / Driver Framework events.
- A snapshot of battery status, battery capacity where exposed by WMI, and the
  active Windows power scheme.
- ETW provider/category counts and a SHA-256 digest of the local ETL file.

The parser deliberately does not export raw ETW event payloads, device instance
IDs, serial numbers, user names or command lines. The ETL file remains local.
Review generated JSON before sharing it.

## Parse an existing trace

    wdd-telemetry parse-etl capture.etl --output trace-summary.json

This uses tracerpt.exe, included with the Windows Performance Toolkit.
The ETW provider classification is intentionally conservative. A GeneralProfile
trace will not contain every driver or power provider on every device; absence
of events is not evidence that a driver is healthy.

## Upload to IntegrationHub

Create an IntegrationHub API key scoped to an enabled integration, then run:

    $env:INTEGRATIONHUB_API_KEY = "..."
    wdd-telemetry collect --endpoint https://example.com/api/v1/device-telemetry/reports

The client sends only the normalised report using X-API-Key. HTTPS is required,
except for loopback development. Do not commit API keys or generated reports.

## Limitations

- Collection requires native Windows; Linux CI can test the parser with XML fixtures.
- The WPR profile is configurable, but this first implementation uses the
  installed profile name and does not install a custom WPRP provider profile.
- Battery fields depend on hardware and WMI support. Missing values remain null.
- Event Log access depends on local policy and permissions. Inaccessible logs
  are omitted rather than interpreted as zero incidents.
- Fleet results are based on devices that explicitly upload reports. No OEM-wide
  or Microsoft fleet dataset is included.
- Driver event counts are diagnostic signals, not attribution of causality.
