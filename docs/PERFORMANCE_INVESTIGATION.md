# Windows performance and power investigation

This guide closes the gap between collecting ETW metadata and investigating a measurable Windows performance or energy issue. Capture in WPR, inspect in WPA, export relevant tables, analyse those exports, make one change, and repeat the same workload.

## 1. Capture and inspect a real trace

Run a short trace while reproducing one named scenario:

~~~powershell
wpr -start GeneralProfile -filemode
# Reproduce one scenario, such as cold application launch or sign-in.
wpr -stop startup-before.etl "startup baseline"
~~~

Open the ETL in Windows Performance Analyzer (WPA). Check for lost events and verify that the capture covers the reproduction interval. Add and inspect these tables where available:

- CPU Usage (Sampled): group by Process, then Stack.
- Disk Usage: group by Process and I/O Type; inspect Response Time and Service Time.
- DPC/ISR: group by Module and Function, then inspect the responsible stacks.
- For power work, inspect the CPU frequency, idle-state and power tables exposed by the installed WPA profile. Not every profile records every table.

Export CPU Usage and Disk Usage to CSV. Export DPC/ISR or a driver/module CPU table separately when investigating a kernel or driver hotspot. WPA remains the primary tool for time ranges, stack inspection and correlation; the CSV analyser is a repeatable summary, not a replacement for WPA.

## 2. Analyse the exported tables

~~~powershell
wdd-performance analyze-wpa --cpu-csv .\cpu-usage.csv --disk-csv .\disk-usage.csv --driver-csv .\driver-cpu.csv --duration-seconds 60 --scenario cold-app-launch --output .\startup-before.json
~~~

The analyser records top process CPU time, CPU share, disk response/service-time percentiles, transfer volume and optional driver/module CPU share. It emits investigation leads when a process consumes at least half of one logical CPU, the exported p95 disk response time is at least 50 ms, or a .sys module accounts for at least 15% of exported driver CPU time.

These are screening thresholds, not universal performance requirements. Check time alignment and stacks in WPA before attributing a delay to a process, disk or driver. A process with high CPU may be doing useful work rather than blocking startup. High disk response time can be caused by an upstream queue.

## 3. Measure an improvement

Record the exact workload, Windows build, driver versions, power scheme, plugged-in state, brightness, background applications and capture profile. Change one thing at a time. Repeat the workload with the same duration and WPA table configuration.

~~~powershell
wdd-performance compare .\startup-before.json .\startup-after.json --output .\startup-comparison.json
~~~

The comparison reports changes in CPU milliseconds per trace second and p95 disk response time. Positive reductions mean the measured value decreased. Repeat the run to estimate variance before describing the change as an improvement.

## 4. Investigate battery and power behaviour

Capture Windows power-efficiency findings:

~~~powershell
wdd-performance energy-report --duration-seconds 60 --output-dir .\power-output
~~~

The complete powercfg-energy-report.html remains local. Review its Error and Warning sections and identify the process, device or power policy involved.

Measure battery draw during a fixed workload:

~~~powershell
wdd-performance sample-power --duration-seconds 300 --interval-seconds 10 --scenario video-playback --output .\power-before.json
~~~

Repeat after one targeted change, on battery, with the same workload, brightness, power scheme and background conditions. Compare the two samples:

~~~powershell
wdd-performance compare-power .\power-before.json .\power-after.json --output .\power-comparison.json
~~~

The capacity-delta estimate uses WMI battery capacity values over elapsed time. It is hardware-dependent and is not equivalent to an external power analyser. AC-powered samples are rejected. Repeat multiple times and report the spread, not only the best run.

## 5. Example investigation record

Use this format for each real investigation:

| Field | Record |
|---|---|
| Symptom | What was slow or consuming power, and how it was reproduced |
| Scope | One device, a hardware/model cohort, an OS build, or multiple cohorts |
| Baseline | Trace ID/hash, device/build/driver, scenario, duration and metrics |
| Evidence | WPA time range, process/thread/module, stack, disk and power signals |
| Hypothesis | One cause that explains the measured symptom |
| Change | Code, driver/configuration or workload change; one change at a time |
| Validation | Repeated before/after runs under the same conditions |
| Result | Absolute values, percentage change, run-to-run spread and regressions |
| Decision | Keep, revert or investigate further |

Never use an aggregate event count as proof of root cause. A driver version associated with failures is a candidate for investigation, not proof that the driver caused them. The fleet service applies minimum-sample safeguards before it emits cohort findings.

## 6. Limits

- A real ETL must be captured on Windows and inspected in WPA. Linux tests only exercise CSV parsing and comparison logic.
- The collector stores ETW metadata and keeps the ETL local. WPA exports are analysed locally and are not uploaded as raw trace data.
- Power measurements require battery hardware that exposes usable WMI values.
- One before/after run cannot establish causation. Repeat under controlled and comparable conditions.
