/**
 * Lightweight, timeout-bounded, read-only macOS sampler with strict overlap guard,
 * cached host metadata (`hw.memsize`, `hw.logicalcpu`, `ComputerName`), host Node `os.cpus().times`
 * snapshot capture, and C-locale execution for orca-hardfire (0.1.2-rc.4+hardfire).
 *
 * Supports three tiers:
 * 1. `sampleFastKernel()` — ultra-lightweight closed-panel probe (ONLY 2 sysctl calls:
 *    `kern.memorystatus_vm_pressure_level` + `vm.swapusage`) for ~10s status bar freshness.
 * 2. `sampleFastBootstrap()` — cold-start Phase 1 probe (ONLY fast commands: `vm_stat`,
 *    `swapusage`, `kernel_pressure`, `hw.memsize`, `hw.logicalcpu`, `ComputerName`, plus 1st
 *    host Node `os.cpus().times` baseline; skips slow `ps` & `memory_pressure -Q`) so first
 *    screen shows real hostname and physical memory immediately while process attribution
 *    and the 2nd CPU reading fill asynchronously in Phase 2.
 * 3. `sample()` — full read-only snapshot (`vm_stat`, `swapusage`, `kernel_pressure`,
 *    `memory_pressure -Q`, `ps -axo pid=,ppid=,rss=,pcpu=,lstart=,ucomm=`, plus host Node
 *    `os.cpus().times` cumulative counters and cached `hw.memsize`, `hw.logicalcpu`, `ComputerName`).
 *
 * Privacy & Security Rules:
 * - Forces `LC_ALL=C` and `LANG=C` in subprocess env.
 * - Uses child_process.execFile with shell: false and a fixed allowlist of read-only macOS commands.
 * - Never inspects CLI flags, env vars, file paths, working dirs, or terminals.
 */

import { execFile } from "node:child_process";
import os from "node:os";
import { LIMITS } from "./constants.mjs";
import {
  parseComputerName,
  parseHwMemsize,
  parseKernelPressureLevel,
  parseLogicalCpuCount,
  parseMemoryPressureOutput,
  parsePsOutput,
  parseSwapUsage,
  parseVmStat,
} from "./parsers.mjs";

const CPU_TIME_FIELDS = ["user", "nice", "sys", "idle", "irq"];

/**
 * Captures an immutable snapshot of per-core and aggregate cumulative CPU times
 * from host Node `os.cpus()`. Returns `{ ok: false }` on any throw, empty list,
 * or non-finite / negative counter value (never fabricates 0).
 */
export function captureOsCpuTimesSnapshot(cpusProvider = () => os.cpus()) {
  try {
    if (typeof cpusProvider !== "function") {
      return { ok: false, error: "cpus_provider_missing", coreCount: null, total: null, idle: null, perCore: null };
    }
    const list = cpusProvider();
    if (!Array.isArray(list) || list.length === 0) {
      return { ok: false, error: "os_cpus_empty", coreCount: null, total: null, idle: null, perCore: null };
    }
    let total = 0;
    let idle = 0;
    const perCore = [];
    for (let i = 0; i < list.length; i += 1) {
      const entry = list[i];
      const times = entry && typeof entry === "object" ? entry.times : null;
      if (!times || typeof times !== "object") {
        return { ok: false, error: "os_cpus_times_missing", coreCount: null, total: null, idle: null, perCore: null };
      }
      let coreTotal = 0;
      for (const field of CPU_TIME_FIELDS) {
        const val = times[field];
        if (typeof val !== "number" || !Number.isFinite(val) || val < 0) {
          return { ok: false, error: `invalid_cpu_time_${field}`, coreCount: null, total: null, idle: null, perCore: null };
        }
        coreTotal += val;
      }
      const coreIdle = times.idle;
      if (!Number.isFinite(coreTotal) || coreTotal < coreIdle) {
        return { ok: false, error: "invalid_core_total", coreCount: null, total: null, idle: null, perCore: null };
      }
      total += coreTotal;
      idle += coreIdle;
      perCore.push({ total: coreTotal, idle: coreIdle });
    }
    return {
      ok: true,
      error: null,
      coreCount: list.length,
      total,
      idle,
      perCore,
    };
  } catch (err) {
    return {
      ok: false,
      error: err?.code || err?.message || "os_cpus_threw",
      coreCount: null,
      total: null,
      idle: null,
      perCore: null,
    };
  }
}

export const READONLY_COMMANDS = Object.freeze({
  HW_MEMSIZE: Object.freeze({ bin: "/usr/sbin/sysctl", args: ["-n", "hw.memsize"] }),
  HW_LOGICALCPU: Object.freeze({ bin: "/usr/sbin/sysctl", args: ["-n", "hw.logicalcpu"] }),
  COMPUTER_NAME: Object.freeze({ bin: "/usr/sbin/scutil", args: ["--get", "ComputerName"] }),
  KERN_HOSTNAME: Object.freeze({ bin: "/usr/sbin/sysctl", args: ["-n", "kern.hostname"] }),
  SWAP_USAGE: Object.freeze({ bin: "/usr/sbin/sysctl", args: ["-n", "vm.swapusage"] }),
  KERNEL_PRESSURE: Object.freeze({
    bin: "/usr/sbin/sysctl",
    args: ["-n", "kern.memorystatus_vm_pressure_level"],
  }),
  VM_STAT: Object.freeze({ bin: "/usr/bin/vm_stat", args: [] }),
  MEMORY_PRESSURE: Object.freeze({ bin: "/usr/bin/memory_pressure", args: ["-Q"] }),
  PS_TABLE: Object.freeze({
    bin: "/bin/ps",
    args: ["-axo", "pid=,ppid=,rss=,pcpu=,lstart=,ucomm="],
  }),
});

export const SAFE_READONLY_SUBPROCESS_ENV = Object.freeze({
  PATH: "/usr/bin:/bin:/usr/sbin:/sbin",
  LC_ALL: "C",
  LANG: "C",
});

export function defaultExecRunner(bin, args, options = {}) {
  const timeoutMs = options.timeoutMs ?? LIMITS.COMMAND_TIMEOUT_MS;
  const maxBuffer = options.maxBuffer ?? LIMITS.COMMAND_MAX_BUFFER_BYTES;
  const signal = options.signal;

  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      const err = new Error("Command aborted before start");
      err.code = "ABORT_ERR";
      reject(err);
      return;
    }

    let settled = false;
    const child = execFile(
      bin,
      args,
      {
        shell: false,
        timeout: timeoutMs,
        maxBuffer,
        killSignal: "SIGTERM",
        windowsHide: true,
        env: {
          ...SAFE_READONLY_SUBPROCESS_ENV,
          TZ: process.env.TZ || undefined,
        },
      },
      (error, stdout, stderr) => {
        if (settled) return;
        settled = true;
        cleanup();
        if (error) {
          if (error.killed && error.signal === "SIGTERM") {
            error.timedOut = true;
          }
          reject(error);
          return;
        }
        resolve({ stdout: String(stdout ?? ""), stderr: String(stderr ?? "") });
      },
    );

    let forceKillTimer = null;
    const onAbort = () => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        child.kill("SIGTERM");
        forceKillTimer = setTimeout(() => {
          try {
            child.kill("SIGKILL");
          } catch {
            // Child already exited
          }
        }, 250);
        forceKillTimer.unref?.();
      } catch {
        // Ignore kill error
      }
      const err = new Error("Command aborted");
      err.code = "ABORT_ERR";
      reject(err);
    };

    const cleanup = () => {
      if (signal) {
        signal.removeEventListener("abort", onAbort);
      }
      if (forceKillTimer) {
        clearTimeout(forceKillTimer);
        forceKillTimer = null;
      }
    };

    if (signal) {
      signal.addEventListener("abort", onAbort, { once: true });
    }
  });
}

export class MacMemorySampler {
  constructor(options = {}) {
    this.execRunner = options.execRunner || defaultExecRunner;
    this.cpusProvider = options.cpusProvider || (() => os.cpus());
    this.platform = options.platform ?? process.platform;
    this.now = options.now || (() => Date.now());
    this.commandTimeoutMs = options.commandTimeoutMs ?? LIMITS.COMMAND_TIMEOUT_MS;
    this.sampleBudgetMs = options.sampleBudgetMs ?? LIMITS.SAMPLE_BUDGET_MS;

    this.cachedTotalPhysicalBytes = null;
    this.cachedLogicalCpuCount =
      typeof options.logicalCpuCount === "number" && options.logicalCpuCount > 0
        ? Math.round(options.logicalCpuCount)
        : null;
    this.cachedHostName =
      typeof options.hostName === "string" && options.hostName.trim()
        ? parseComputerName(options.hostName)
        : null;

    this.inFlight = false;
    this.activeAbortController = null;

    this.stats = {
      sampleCount: 0,
      fullSampleCount: 0,
      fastProbeCount: 0,
      fastBootstrapCount: 0,
      totalSubprocessCalls: 0,
      overlapSkippedCount: 0,
      timeoutCount: 0,
      errorCount: 0,
      lastDurationMs: null,
      maxDurationMs: 0,
      avgDurationMs: null,
      lastFastProbeDurationMs: null,
      avgFastProbeDurationMs: null,
      lastFastBootstrapDurationMs: null,
    };
  }

  isInFlight() {
    return this.inFlight;
  }

  abortActive() {
    if (this.activeAbortController) {
      try {
        this.activeAbortController.abort();
      } catch {
        // Ignore abort errors
      }
      this.activeAbortController = null;
    }
  }

  getStats() {
    return { ...this.stats };
  }

  async _runOne(commandKey, commandSpec, signal) {
    const startedAt = this.now();
    this.stats.totalSubprocessCalls += 1;
    try {
      const result = await this.execRunner(commandSpec.bin, commandSpec.args, {
        timeoutMs: this.commandTimeoutMs,
        maxBuffer: LIMITS.COMMAND_MAX_BUFFER_BYTES,
        signal,
        env: SAFE_READONLY_SUBPROCESS_ENV,
      });
      return {
        ok: true,
        key: commandKey,
        stdout: result?.stdout ?? "",
        durationMs: Math.max(0, this.now() - startedAt),
        timedOut: false,
        error: null,
      };
    } catch (err) {
      const timedOut = Boolean(err?.timedOut || err?.code === "ETIMEDOUT");
      const aborted = Boolean(err?.code === "ABORT_ERR" || signal?.aborted);
      if (timedOut) {
        this.stats.timeoutCount += 1;
      } else if (!aborted) {
        this.stats.errorCount += 1;
      }
      return {
        ok: false,
        key: commandKey,
        stdout: "",
        durationMs: Math.max(0, this.now() - startedAt),
        timedOut,
        aborted,
        error: err?.code || err?.message || "command_failed",
      };
    }
  }

  /**
   * Ultra-low-overhead closed-panel probe: executes ONLY 2 sysctl calls
   * (`kern.memorystatus_vm_pressure_level` + `vm.swapusage`) with timeout & overlap guard.
   */
  async sampleFastKernel() {
    if (this.inFlight) {
      this.stats.overlapSkippedCount += 1;
      return {
        skipped: true,
        reason: "overlap",
        probeMode: "fast_kernel",
        timestamp: this.now(),
      };
    }

    const startedAt = this.now();
    if (this.platform !== "darwin") {
      return {
        skipped: false,
        supported: false,
        probeMode: "fast_kernel",
        hostName: this.cachedHostName,
        unsupportedReason: `当前宿主平台为 ${this.platform}，本插件仅对 macOS (darwin) 执行只读内核探测；指标保持未知。`,
        timestamp: startedAt,
        durationMs: 0,
        pressure: {
          kernelLevel: null,
          kernelLabel: "未知",
        },
        cpu: {
          logicalCpuCount: this.cachedLogicalCpuCount,
          rawTotalCpuPercent: null,
          normalizedPercent: null,
          clamped: false,
        },
        swap: {
          totalBytes: null,
          usedBytes: null,
          freeBytes: null,
          encrypted: null,
        },
        meta: {
          commandErrors: [],
          timedOutCommands: [],
          budgetTimedOut: false,
          partialFailure: true,
        },
      };
    }

    this.inFlight = true;
    const controller = new AbortController();
    this.activeAbortController = controller;

    let budgetTimedOut = false;
    const budgetTimer = setTimeout(() => {
      budgetTimedOut = true;
      try {
        controller.abort();
      } catch {
        // Ignore
      }
    }, Math.min(this.sampleBudgetMs, 2500));
    budgetTimer.unref?.();

    try {
      const results = await Promise.all([
        this._runOne("kernel_pressure", READONLY_COMMANDS.KERNEL_PRESSURE, controller.signal),
        this._runOne("swapusage", READONLY_COMMANDS.SWAP_USAGE, controller.signal),
      ]);
      const byKey = new Map(results.map((r) => [r.key, r]));

      const kernelRes = byKey.get("kernel_pressure");
      const swapRes = byKey.get("swapusage");

      const kernelPressure = kernelRes?.ok
        ? parseKernelPressureLevel(kernelRes.stdout)
        : { kernelLevel: null, severity: "unknown", label: "未知" };
      const swap = swapRes?.ok ? parseSwapUsage(swapRes.stdout) : parseSwapUsage("");

      const commandErrors = [];
      const timedOutCommands = [];
      for (const r of results) {
        if (!r.ok) {
          if (r.timedOut || budgetTimedOut) {
            timedOutCommands.push(r.key);
          } else {
            commandErrors.push({ command: r.key, error: String(r.error || "failed") });
          }
        }
      }

      const durationMs = Math.max(0, this.now() - startedAt);
      this.stats.fastProbeCount += 1;
      this.stats.lastFastProbeDurationMs = durationMs;
      this.stats.avgFastProbeDurationMs =
        this.stats.avgFastProbeDurationMs === null
          ? durationMs
          : Number(
              (
                (this.stats.avgFastProbeDurationMs * (this.stats.fastProbeCount - 1) + durationMs) /
                this.stats.fastProbeCount
              ).toFixed(1),
            );

      return {
        skipped: false,
        supported: true,
        probeMode: "fast_kernel",
        hostName: this.cachedHostName,
        unsupportedReason: null,
        timestamp: startedAt,
        durationMs,
        pressure: {
          kernelLevel: kernelPressure.kernelLevel,
          kernelLabel: kernelPressure.label,
        },
        cpu: {
          logicalCpuCount: this.cachedLogicalCpuCount,
          rawTotalCpuPercent: null,
          normalizedPercent: null,
          clamped: false,
        },
        swap,
        meta: {
          commandErrors,
          timedOutCommands,
          budgetTimedOut,
          partialFailure: commandErrors.length > 0 || timedOutCommands.length > 0,
        },
      };
    } finally {
      clearTimeout(budgetTimer);
      this.activeAbortController = null;
      this.inFlight = false;
    }
  }

  /**
   * Cold-start Phase 1 probe: executes ONLY fast commands (`vm_stat`, `swapusage`,
   * `kernel_pressure`, plus uncached `hw.memsize`, `hw.logicalcpu`, `ComputerName`) and captures
   * the 1st host Node `os.cpus().times` baseline. Deliberately omits slow `ps` and
   * `memory_pressure -Q` so first screen immediately renders real hostname + physical memory
   * while 5m trend, process attribution, and 2nd-reading CPU fill asynchronously in Phase 2.
   */
  async sampleFastBootstrap() {
    if (this.inFlight) {
      this.stats.overlapSkippedCount += 1;
      return {
        skipped: true,
        reason: "overlap",
        probeMode: "fast_bootstrap",
        timestamp: this.now(),
      };
    }

    const startedAt = this.now();
    if (this.platform !== "darwin") {
      return {
        skipped: false,
        supported: false,
        probeMode: "fast_bootstrap",
        hostName: this.cachedHostName,
        unsupportedReason: `当前宿主平台为 ${this.platform}，本插件仅对 macOS (darwin) 执行只读采样；未采集本机数据，指标均保持未知。`,
        timestamp: startedAt,
        durationMs: 0,
        physical: {
          totalBytes: null,
          wiredBytes: null,
          activeBytes: null,
          inactiveBytes: null,
          speculativeBytes: null,
          purgeableBytes: null,
          anonymousBytes: null,
          fileBackedBytes: null,
          appMemoryBytes: null,
          freeBytes: null,
          physicalUsedEstimateBytes: null,
          usedFormula: null,
          pageSizeBytes: null,
        },
        pressure: {
          kernelLevel: null,
          kernelLabel: "未知",
          freePercent: null,
        },
        cpuTimesSnapshot: { ok: false, error: "non_darwin", coreCount: null, total: null, idle: null, perCore: null },
        cpu: {
          source: "os_cpus_times_delta",
          logicalCpuCount: this.cachedLogicalCpuCount,
          rawTotalCpuPercent: null,
          normalizedPercent: null,
          clamped: false,
        },
        compression: {
          compressedBytes: null,
          uncompressedStoredBytes: null,
          compressorOccupiedPages: null,
          pagesCompressed: null,
          pageouts: null,
          swapins: null,
          swapouts: null,
        },
        swap: {
          totalBytes: null,
          usedBytes: null,
          freeBytes: null,
          encrypted: null,
        },
        processes: [],
        meta: {
          commandErrors: [],
          timedOutCommands: [],
          budgetTimedOut: false,
          bootstrapPhase: true,
          psPending: false,
          psFailed: false,
          parseSkippedLines: 0,
          partialFailure: true,
        },
      };
    }

    this.inFlight = true;
    const controller = new AbortController();
    this.activeAbortController = controller;

    let budgetTimedOut = false;
    const budgetTimer = setTimeout(() => {
      budgetTimedOut = true;
      try {
        controller.abort();
      } catch {
        // Ignore
      }
    }, Math.min(this.sampleBudgetMs, 2500));
    budgetTimer.unref?.();

    try {
      const tasks = [
        this._runOne("vm_stat", READONLY_COMMANDS.VM_STAT, controller.signal),
        this._runOne("swapusage", READONLY_COMMANDS.SWAP_USAGE, controller.signal),
        this._runOne("kernel_pressure", READONLY_COMMANDS.KERNEL_PRESSURE, controller.signal),
      ];
      const needHwMemsize = this.cachedTotalPhysicalBytes === null;
      if (needHwMemsize) {
        tasks.push(this._runOne("hw_memsize", READONLY_COMMANDS.HW_MEMSIZE, controller.signal));
      }
      const needLogicalCpu = this.cachedLogicalCpuCount === null;
      if (needLogicalCpu) {
        tasks.push(this._runOne("hw_logicalcpu", READONLY_COMMANDS.HW_LOGICALCPU, controller.signal));
      }
      const needHostName = this.cachedHostName === null;
      if (needHostName) {
        tasks.push(this._runOne("computer_name", READONLY_COMMANDS.COMPUTER_NAME, controller.signal));
      }

      const results = await Promise.all(tasks);
      const byKey = new Map(results.map((r) => [r.key, r]));

      if (needHwMemsize) {
        const hw = byKey.get("hw_memsize");
        if (hw?.ok) {
          const parsedTotal = parseHwMemsize(hw.stdout);
          if (parsedTotal !== null) this.cachedTotalPhysicalBytes = parsedTotal;
        }
      }
      if (needLogicalCpu) {
        const cpuRes = byKey.get("hw_logicalcpu");
        if (cpuRes?.ok) {
          const parsedCpu = parseLogicalCpuCount(cpuRes.stdout);
          if (parsedCpu !== null) this.cachedLogicalCpuCount = parsedCpu;
        }
      }
      if (needHostName) {
        const cnRes = byKey.get("computer_name");
        const parsedName = cnRes?.ok ? parseComputerName(cnRes.stdout) : null;
        if (parsedName) {
          this.cachedHostName = parsedName;
        } else if (!controller.signal.aborted) {
          const hnRes = await this._runOne("kern_hostname", READONLY_COMMANDS.KERN_HOSTNAME, controller.signal);
          const fallbackName = hnRes?.ok ? parseComputerName(hnRes.stdout) : null;
          if (fallbackName) this.cachedHostName = fallbackName;
        }
      }

      const vmStatRes = byKey.get("vm_stat");
      const swapRes = byKey.get("swapusage");
      const kernelPressureRes = byKey.get("kernel_pressure");

      const vm = vmStatRes?.ok ? parseVmStat(vmStatRes.stdout) : parseVmStat("");
      const swap = swapRes?.ok ? parseSwapUsage(swapRes.stdout) : parseSwapUsage("");
      const kernelPressure = kernelPressureRes?.ok
        ? parseKernelPressureLevel(kernelPressureRes.stdout)
        : { kernelLevel: null, severity: "unknown", label: "未知" };

      // Capture 1st os.cpus().times baseline ONLY; CPU % stays null until 2nd valid reading
      const cpuTimesSnapshot = captureOsCpuTimesSnapshot(this.cpusProvider);
      const effectiveLogicalCpuCount = cpuTimesSnapshot.ok
        ? cpuTimesSnapshot.coreCount
        : this.cachedLogicalCpuCount;

      const coreCommandKeys = new Set(["vm_stat", "swapusage", "kernel_pressure", "hw_memsize"]);
      const commandErrors = [];
      const timedOutCommands = [];
      for (const r of results) {
        if (!r.ok && coreCommandKeys.has(r.key)) {
          if (r.timedOut || budgetTimedOut) timedOutCommands.push(r.key);
          else commandErrors.push({ command: r.key, error: String(r.error || "failed") });
        }
      }

      const durationMs = Math.max(0, this.now() - startedAt);
      this.stats.sampleCount += 1;
      this.stats.fastBootstrapCount += 1;
      this.stats.lastFastBootstrapDurationMs = durationMs;

      return {
        skipped: false,
        supported: true,
        probeMode: "fast_bootstrap",
        hostName: this.cachedHostName,
        unsupportedReason: null,
        timestamp: startedAt,
        durationMs,
        physical: {
          totalBytes: this.cachedTotalPhysicalBytes,
          wiredBytes: vm.wiredBytes,
          activeBytes: vm.activeBytes,
          inactiveBytes: vm.inactiveBytes,
          speculativeBytes: vm.speculativeBytes,
          purgeableBytes: vm.purgeableBytes,
          anonymousBytes: vm.anonymousBytes,
          fileBackedBytes: vm.fileBackedBytes,
          appMemoryBytes: vm.appMemoryBytes,
          freeBytes: vm.freeBytes,
          physicalUsedEstimateBytes: vm.physicalUsedEstimateBytes,
          usedFormula: vm.usedFormula,
          pageSizeBytes: vm.pageSizeBytes,
        },
        pressure: {
          kernelLevel: kernelPressure.kernelLevel,
          kernelLabel: kernelPressure.label,
          freePercent: null,
        },
        cpuTimesSnapshot,
        cpu: {
          source: "os_cpus_times_delta",
          logicalCpuCount: effectiveLogicalCpuCount,
          rawTotalCpuPercent: null,
          normalizedPercent: null,
          clamped: false,
        },
        compression: {
          compressedBytes: vm.compressedBytes,
          uncompressedStoredBytes: vm.uncompressedStoredBytes,
          compressorOccupiedPages: vm.compressorOccupiedPages,
          pagesCompressed: vm.pagesCompressed,
          pageouts: vm.pageouts,
          swapins: vm.swapins,
          swapouts: vm.swapouts,
        },
        swap,
        processes: [],
        meta: {
          commandErrors,
          timedOutCommands,
          budgetTimedOut,
          bootstrapPhase: true,
          psPending: true,
          psFailed: false,
          osCpusError: cpuTimesSnapshot.ok ? null : cpuTimesSnapshot.error,
          parseSkippedLines: 0,
          partialFailure: commandErrors.length > 0 || timedOutCommands.length > 0,
        },
      };
    } finally {
      clearTimeout(budgetTimer);
      this.activeAbortController = null;
      this.inFlight = false;
    }
  }

  /**
   * Captures a full bounded read-only snapshot (physical memory, kernel pressure,
   * normalized whole-machine CPU %, host computer name, swap, and process table).
   */
  async sample() {
    if (this.inFlight) {
      this.stats.overlapSkippedCount += 1;
      return {
        skipped: true,
        reason: "overlap",
        probeMode: "full",
        timestamp: this.now(),
      };
    }

    const startedAt = this.now();

    if (this.platform !== "darwin") {
      return {
        skipped: false,
        supported: false,
        probeMode: "full",
        hostName: this.cachedHostName,
        unsupportedReason: `当前宿主平台为 ${this.platform}，本插件仅对 macOS (darwin) 执行只读采样；未采集本机数据，指标均保持未知。`,
        timestamp: startedAt,
        durationMs: 0,
        physical: {
          totalBytes: null,
          wiredBytes: null,
          activeBytes: null,
          inactiveBytes: null,
          speculativeBytes: null,
          purgeableBytes: null,
          anonymousBytes: null,
          fileBackedBytes: null,
          appMemoryBytes: null,
          freeBytes: null,
          physicalUsedEstimateBytes: null,
          usedFormula: null,
          pageSizeBytes: null,
        },
        pressure: {
          kernelLevel: null,
          kernelLabel: "未知",
          freePercent: null,
        },
        cpu: {
          logicalCpuCount: this.cachedLogicalCpuCount,
          rawTotalCpuPercent: null,
          normalizedPercent: null,
          clamped: false,
        },
        compression: {
          compressedBytes: null,
          uncompressedStoredBytes: null,
          compressorOccupiedPages: null,
          pagesCompressed: null,
          pageouts: null,
          swapins: null,
          swapouts: null,
        },
        swap: {
          totalBytes: null,
          usedBytes: null,
          freeBytes: null,
          encrypted: null,
        },
        processes: [],
        meta: {
          commandErrors: [],
          timedOutCommands: [],
          parseSkippedLines: 0,
          partialFailure: true,
        },
      };
    }

    this.inFlight = true;
    const controller = new AbortController();
    this.activeAbortController = controller;

    let budgetTimedOut = false;
    const budgetTimer = setTimeout(() => {
      budgetTimedOut = true;
      try {
        controller.abort();
      } catch {
        // Ignore
      }
    }, this.sampleBudgetMs);
    budgetTimer.unref?.();

    try {
      const tasks = [
        this._runOne("vm_stat", READONLY_COMMANDS.VM_STAT, controller.signal),
        this._runOne("swapusage", READONLY_COMMANDS.SWAP_USAGE, controller.signal),
        this._runOne("kernel_pressure", READONLY_COMMANDS.KERNEL_PRESSURE, controller.signal),
        this._runOne("memory_pressure", READONLY_COMMANDS.MEMORY_PRESSURE, controller.signal),
        this._runOne("ps", READONLY_COMMANDS.PS_TABLE, controller.signal),
      ];

      const needHwMemsize = this.cachedTotalPhysicalBytes === null;
      if (needHwMemsize) {
        tasks.push(this._runOne("hw_memsize", READONLY_COMMANDS.HW_MEMSIZE, controller.signal));
      }
      const needLogicalCpu = this.cachedLogicalCpuCount === null;
      if (needLogicalCpu) {
        tasks.push(this._runOne("hw_logicalcpu", READONLY_COMMANDS.HW_LOGICALCPU, controller.signal));
      }
      const needHostName = this.cachedHostName === null;
      if (needHostName) {
        tasks.push(this._runOne("computer_name", READONLY_COMMANDS.COMPUTER_NAME, controller.signal));
      }

      const results = await Promise.all(tasks);
      const byKey = new Map(results.map((r) => [r.key, r]));

      if (needHwMemsize) {
        const hw = byKey.get("hw_memsize");
        if (hw?.ok) {
          const parsedTotal = parseHwMemsize(hw.stdout);
          if (parsedTotal !== null) {
            this.cachedTotalPhysicalBytes = parsedTotal;
          }
        }
      }

      if (needLogicalCpu) {
        const cpuRes = byKey.get("hw_logicalcpu");
        if (cpuRes?.ok) {
          const parsedCpu = parseLogicalCpuCount(cpuRes.stdout);
          if (parsedCpu !== null) {
            this.cachedLogicalCpuCount = parsedCpu;
          }
        }
      }

      if (needHostName) {
        const cnRes = byKey.get("computer_name");
        const parsedName = cnRes?.ok ? parseComputerName(cnRes.stdout) : null;
        if (parsedName) {
          this.cachedHostName = parsedName;
        } else if (!controller.signal.aborted) {
          const hnRes = await this._runOne("kern_hostname", READONLY_COMMANDS.KERN_HOSTNAME, controller.signal);
          const fallbackName = hnRes?.ok ? parseComputerName(hnRes.stdout) : null;
          if (fallbackName) {
            this.cachedHostName = fallbackName;
          }
        }
      }

      const vmStatRes = byKey.get("vm_stat");
      const swapRes = byKey.get("swapusage");
      const kernelPressureRes = byKey.get("kernel_pressure");
      const memPressureRes = byKey.get("memory_pressure");
      const psRes = byKey.get("ps");

      const vm = vmStatRes?.ok ? parseVmStat(vmStatRes.stdout) : parseVmStat("");
      const swap = swapRes?.ok ? parseSwapUsage(swapRes.stdout) : parseSwapUsage("");
      const kernelPressure = kernelPressureRes?.ok
        ? parseKernelPressureLevel(kernelPressureRes.stdout)
        : { kernelLevel: null, severity: "unknown", label: "未知" };
      const memPressure = memPressureRes?.ok
        ? parseMemoryPressureOutput(memPressureRes.stdout)
        : { freePercent: null };
      const psParsed = psRes?.ok
        ? parsePsOutput(psRes.stdout)
        : { processes: [], parseSkippedLines: 0 };

      // Capture macOS host Node os.cpus().times snapshot for whole-machine CPU cumulative delta.
      // Whole-machine CPU % is NEVER derived from summing ps %cpu.
      const cpuTimesSnapshot = captureOsCpuTimesSnapshot(this.cpusProvider);
      const effectiveLogicalCpuCount = cpuTimesSnapshot.ok
        ? cpuTimesSnapshot.coreCount
        : this.cachedLogicalCpuCount;

      // Optional cached metadata lookups (computer_name / hw_logicalcpu) should not flag partialFailure
      // when core memory telemetry succeeded cleanly
      const coreCommandKeys = new Set(["vm_stat", "swapusage", "kernel_pressure", "memory_pressure", "ps", "hw_memsize"]);
      const commandErrors = [];
      const timedOutCommands = [];
      for (const r of results) {
        if (!r.ok && coreCommandKeys.has(r.key)) {
          if (r.timedOut || budgetTimedOut) {
            timedOutCommands.push(r.key);
          } else {
            commandErrors.push({ command: r.key, error: String(r.error || "failed") });
          }
        }
      }

      const durationMs = Math.max(0, this.now() - startedAt);
      this.stats.sampleCount += 1;
      this.stats.fullSampleCount += 1;
      this.stats.lastDurationMs = durationMs;
      this.stats.maxDurationMs = Math.max(this.stats.maxDurationMs, durationMs);
      this.stats.avgDurationMs =
        this.stats.avgDurationMs === null
          ? durationMs
          : Number(
              (
                (this.stats.avgDurationMs * (this.stats.fullSampleCount - 1) + durationMs) /
                this.stats.fullSampleCount
              ).toFixed(1),
            );

      return {
        skipped: false,
        supported: true,
        probeMode: "full",
        hostName: this.cachedHostName,
        unsupportedReason: null,
        timestamp: startedAt,
        durationMs,
        physical: {
          totalBytes: this.cachedTotalPhysicalBytes,
          wiredBytes: vm.wiredBytes,
          activeBytes: vm.activeBytes,
          inactiveBytes: vm.inactiveBytes,
          speculativeBytes: vm.speculativeBytes,
          purgeableBytes: vm.purgeableBytes,
          anonymousBytes: vm.anonymousBytes,
          fileBackedBytes: vm.fileBackedBytes,
          appMemoryBytes: vm.appMemoryBytes,
          freeBytes: vm.freeBytes,
          physicalUsedEstimateBytes: vm.physicalUsedEstimateBytes,
          usedFormula: vm.usedFormula,
          pageSizeBytes: vm.pageSizeBytes,
        },
        pressure: {
          kernelLevel: kernelPressure.kernelLevel,
          kernelLabel: kernelPressure.label,
          freePercent: memPressure.freePercent,
        },
        cpuTimesSnapshot,
        cpu: {
          source: "os_cpus_times_delta",
          logicalCpuCount: effectiveLogicalCpuCount,
          rawTotalCpuPercent: null,
          normalizedPercent: null,
          clamped: false,
        },
        compression: {
          compressedBytes: vm.compressedBytes,
          uncompressedStoredBytes: vm.uncompressedStoredBytes,
          compressorOccupiedPages: vm.compressorOccupiedPages,
          pagesCompressed: vm.pagesCompressed,
          pageouts: vm.pageouts,
          swapins: vm.swapins,
          swapouts: vm.swapouts,
        },
        swap,
        processes: psParsed.processes,
        meta: {
          commandErrors,
          timedOutCommands,
          budgetTimedOut,
          bootstrapPhase: false,
          psPending: false,
          psFailed: !psRes?.ok,
          osCpusError: cpuTimesSnapshot.ok ? null : cpuTimesSnapshot.error,
          parseSkippedLines: psParsed.parseSkippedLines,
          partialFailure: commandErrors.length > 0 || timedOutCommands.length > 0,
        },
      };
    } finally {
      clearTimeout(budgetTimer);
      this.activeAbortController = null;
      this.inFlight = false;
    }
  }
}
