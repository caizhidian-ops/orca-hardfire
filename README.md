# orca-hardfire 0.1.2

[简体中文](README_ZH.md) · [Changes](CHANGELOG.md) · [MIT](LICENSE)

Independent community plugin by caizhidian-ops for Orca on macOS. Chinese UI. See local memory pressure, estimated physical usage, swap, CPU trends and process groups. **No automatic desktop alerts by default.** No companion service is required for local readings. No affiliation with Orca or Apple.

![Synthetic illustration of two trend cards, not a device capture](assets/preview.png)

## Before installing

Use Orca ≥1.4.320 on a Mac with plugins enabled and the standard system tools. This source runs directly with Node built-ins. No build, package install or separate daemon required. Other hosts cannot report Mac metrics. Data describes the machine running the worker. Real Mac behavior, multiple windows and upgrades remain unverified.

1. Disable older copies first. Review the files at a trusted commit. With repository access, use `orca plugin install caizhidian-ops/orca-hardfire@<commit>` replacing the placeholder with the full commit. Check the publisher, hash and grants before following Orca’s approval prompt. The host must have repository access.
2. Open **orca-hardfire** in the sidebar or use the memory status item. If native opening fails, the bundled fallback calls the local Orca CLI for the old key and may fail or open an older copy. Select the sidebar manually or run `orca plugin open caizhidian-ops.mac-mem-watch --panel memory-panel`.
3. To stop, disable the plugin in plugin settings. For rollback, keep a trusted prior source and backup first. Disable the new copy, remove it if necessary, then restore the previous source under its original identity and review access again. Removal may lose state. No automatic downgrade, transfer or merge.

Old folders without a publisher use `local.mac-mem-watch`. This version declares `caizhidian-ops` and the Git owner determines the same key. Even folder installs can use the new key. Approvals, history, settings, cooldowns and receipts are separate across keys. Running both risks duplicate probes, competing commands and repeated notices. The old namespace cannot suppress new notices. Older independent settings can migrate to silent mode within a key.

## Access and privacy

A trusted worker runs with **your account’s full host access**. The two grants (storage:own and notifications:show) do not sandbox Node. After activation it calls sysctl, scutil, vm_stat, memory_pressure -Q and ps, and reads Node CPU counters. This includes computer name or hostname and visible processes across accounts (PID, parent, start time, short command name, RSS, CPU). It requests no process arguments or environment columns. Names may identify people or activity. Panels, host requests, summaries and notifications may expose details. Review before sharing.

Local plugin storage includes settings, recent sample summaries, daily aggregates, category trends, alert state, notification records and optional guard events. No network upload, process termination or system tuning found in the source. Guard log access defaults off. With stored authorization in guard mode the adapter reads up to 256 KiB from the current user’s fixed resource-guard alerts.jsonl tail (up to 500 lines, 60 retained events). Missing or invalid records cannot confirm delivery. No guard is bundled. There is no general setup UI for this integration. External delivery labels describe records only. A test request can show a real notification even when automatic sending is locked. Its wording does not guarantee future alerts.

## Reading the panel

- Default cadence is about 10 s with a visible panel. Closed panels still allow kernel probes about every 10 s and full readings about every 30 s. Worker lifetime, sleep, permissions and timeouts cause gaps. Background sampling uses CPU and energy. Stale readings after about 35 s need a refresh.
- CPU needs adjacent valid counters. First launch, restart, zero delta or a core change can show --% or missing data. Early short intervals can fluctuate. A missing sample is unknown. Process CPU and whole-machine CPU use different scales. Truncated names, shared pages and limited lists affect estimates. Kernel pressure is independent of RAM usage.
- The five-minute view can have gaps. At most 120 recent points in memory, 90 persisted, 48 recent RSS snapshots in memory, 16 trend points per category and 50 notification records. Local-day buckets span five minutes each and reset across dates. Older details may be unavailable. No continuous archive.
- Visibility tracks up to eight panel IDs, expiring after about 35 s without renewal. Extra or throttled panels can lose fast updates. Closing one window may leave another active. Requests are paged and bounded. This is a single-host monitor, with no cross-device synchronization.

## Integration limits

Only allow trusted configuration callers. Stored flags control guard reads and independent sending. General configuration updates do not enforce the same duplicate-sender confirmation as the dedicated coordination handler. A configuration change can immediately trigger a log read. A separately enabled local sender can duplicate external alerts. Its default cooldown is ten minutes, with escalation exceptions and hourly caps. Do not rely on cross-sender deduplication. Sampling uses the host time zone and the fallback CLI inherits the worker environment.

Large lists are partial (up to six instances per category, five children per instance, 24 roots and 90 tree nodes). Commands may time out after 2.5 seconds or exceed a 2 MiB buffer. The first CPU indication may say missing while a baseline is forming.
