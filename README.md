# Hardfire for Orca 0.1.3

[简体中文](README_ZH.md) · [Changes](CHANGELOG.md) · [MIT](LICENSE)

## Can your Mac handle one more agent?

One agent is writing code. Another is running tests. A third has a browser open to check the results. You finish typing the next prompt, but the cursor is still halfway across the line.

RAM is running low. Swap is climbing.

*My hard drive is on fire.*

That’s how **Hardfire for Orca** got its name. Before you start closing agents mid-task, open the Orca sidebar and select a spike. See whether Codex, your browser, or another app was using the most memory or CPU at that moment.

Check memory pressure and swap, then compare process memory and CPU rankings around the spike. Swap is a Mac-wide total. It cannot tell you how much each app used.

Independent community plugin by caizhidian-ops for Orca on macOS. Chinese UI. See local memory pressure, estimated physical usage, swap, CPU trends and process groups. **No automatic desktop alerts by default.** Local readings work without a separate guard. No affiliation with Orca or Apple.

![Synthetic illustration of two trend cards, not a device capture](assets/preview.png)

## Before installing

Use Orca ≥1.4.320 on a Mac with plugins enabled and the standard system tools. This source runs directly with Node built-ins. No build, package install or separate daemon required. Other hosts cannot report Mac metrics. Data describes the machine running the worker. Real Mac behavior, multiple windows and upgrades remain unverified.

1. Disable older copies first. Review the files at a trusted commit. With repository access, use `orca plugin install caizhidian-ops/orca-hardfire@<commit>` replacing the placeholder with the full commit. Check the publisher, hash and grants before following Orca’s approval prompt. The host must have repository access.
2. Open **Hardfire for Orca** in the sidebar or use the memory status item. If native opening fails, the bundled fallback calls the local Orca CLI using the manifest publisher and plugin ID (with `local` for a missing or invalid publisher). If that fails, use the sidebar. For this publisher, the manual command is `orca plugin open caizhidian-ops.mac-mem-watch --panel memory-panel`.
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

Guard log authorization accepts only booleans. Revoking through either settings API preserves merged history and discards late results from earlier reads. System reads and writes already submitted may finish. **If saving a revocation fails, reads stop for this session, but the old permission may return on restart.** The API reports the failure and warning. The regular panel shows no warning. Callers should check `ok` and `persisted` and retry a failed save until confirmed.

Large lists are partial (up to six instances per category, five children per instance, 24 roots and 90 tree nodes). Commands may time out after 2.5 seconds or exceed a 2 MiB buffer. The first CPU indication may say missing while a baseline is forming.
