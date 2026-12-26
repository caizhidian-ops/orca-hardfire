/**
 * Pure parsers for lightweight read-only macOS system outputs (orca-hardfire 0.1.2-rc.1+hardfire).
 *
 * Accuracy, Privacy & Safety Guarantees:
 * - Supports macOS Activity Monitor exact Memory Used formula (`(Anonymous - Purgeable) + Wired + Compressor Occupied`)
 *   when `Anonymous pages` is present in `vm_stat`, cleanly falling back to `Active + Wired + Compressor Occupied`
 *   when `Anonymous pages` is absent.
 * - Parses `sysctl -n hw.logicalcpu` and `scutil --get ComputerName` / `sysctl -n kern.hostname` safely.
 * - Parses both 6-column `ps -axo pid=,ppid=,rss=,pcpu=,lstart=,ucomm=` (with per-process CPU %)
 *   and backward-compatible 5-column `pid=,ppid=,rss=,lstart=,ucomm=` outputs.
 * - Never parses or accepts CLI flags, environment variables, file path bodies, or terminal contents.
 * - Unknown or missing fields ALWAYS stay null (never coerced to 0).
 */

import { KIB, LIMITS } from "./constants.mjs";

const MONTHS = Object.freeze({
  Jan: "01",
  Feb: "02",
  Mar: "03",
  Apr: "04",
  May: "05",
  Jun: "06",
  Jul: "07",
  Aug: "08",
  Sep: "09",
  Oct: "10",
  Nov: "11",
  Dec: "12",
});

const SIZE_UNIT_MULTIPLIERS = Object.freeze({
  B: 1,
  K: 1024,
  KB: 1024,
  KIB: 1024,
  M: 1024 ** 2,
  MB: 1024 ** 2,
  MIB: 1024 ** 2,
  G: 1024 ** 3,
  GB: 1024 ** 3,
  GIB: 1024 ** 3,
  T: 1024 ** 4,
  TB: 1024 ** 4,
  TIB: 1024 ** 4,
});

function parseSafeNonNegInt(text) {
  if (typeof text !== "string") return null;
  const cleaned = text.trim().replace(/[.,]+$/, "");
  if (!/^\d+$/.test(cleaned)) return null;
  const num = Number(cleaned);
  return Number.isSafeInteger(num) && num >= 0 ? num : null;
}

function parseSafeNonNegFloat(text) {
  if (typeof text !== "string") return null;
  const cleaned = text.trim().replace(",", ".");
  if (!/^\d+(?:\.\d+)?$/.test(cleaned)) return null;
  const num = Number(cleaned);
  return Number.isFinite(num) && num >= 0 ? num : null;
}

export function parseSizeToBytes(raw) {
  if (typeof raw !== "string") return null;
  const normalized = raw.trim().replace(",", ".");
  const match = normalized.match(/^(\d+(?:\.\d+)?)\s*([A-Za-z]{0,3})$/);
  if (!match) return null;
  const value = Number(match[1]);
  if (!Number.isFinite(value) || value < 0) return null;
  const unit = (match[2] || "B").toUpperCase();
  const multiplier = SIZE_UNIT_MULTIPLIERS[unit];
  if (!multiplier) return null;
  return Math.round(value * multiplier);
}

export function parseHwMemsize(stdout) {
  if (typeof stdout !== "string") return null;
  const bytes = parseSafeNonNegInt(stdout.trim());
  if (bytes === null || bytes <= 0) return null;
  return bytes;
}

export function parseLogicalCpuCount(stdout) {
  if (typeof stdout !== "string") return null;
  const count = parseSafeNonNegInt(stdout.trim());
  if (count === null || count <= 0 || count > 2048) return null;
  return count;
}

export function parseComputerName(stdout) {
  if (typeof stdout !== "string") return null;
  const cleaned = stdout
    .split(/\r?\n/)[0]
    ?.replace(/[\x00-\x1f\x7f]/g, "")
    .trim();
  if (!cleaned) return null;
  const maxLen = LIMITS.MAX_HOST_NAME_LENGTH || 128;
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
}

/**
 * Parses `vm_stat` output on macOS (Intel 4096B & Apple Silicon 16384B page sizes).
 */
export function parseVmStat(stdout) {
  const empty = {
    pageSizeBytes: null,
    pagesFree: null,
    pagesActive: null,
    pagesInactive: null,
    pagesSpeculative: null,
    pagesWired: null,
    pagesPurgeable: null,
    pagesAnonymous: null,
    pagesFileBacked: null,
    pagesCompressed: null,
    compressorOccupiedPages: null,
    pageouts: null,
    swapins: null,
    swapouts: null,
    freeBytes: null,
    activeBytes: null,
    inactiveBytes: null,
    speculativeBytes: null,
    wiredBytes: null,
    purgeableBytes: null,
    anonymousBytes: null,
    fileBackedBytes: null,
    appMemoryBytes: null,
    compressedBytes: null,
    uncompressedStoredBytes: null,
    physicalUsedEstimateBytes: null,
    usedFormula: null,
  };

  if (typeof stdout !== "string" || !stdout.trim()) {
    return empty;
  }

  const lines = stdout.split(/\r?\n/);
  const pageSizeMatch = lines[0]?.match(/page size of (\d+) bytes/i);
  const pageSizeBytes = pageSizeMatch ? parseSafeNonNegInt(pageSizeMatch[1]) : null;
  if (!pageSizeBytes || pageSizeBytes <= 0) {
    return empty;
  }

  const fields = new Map();
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i];
    const sepIndex = line.indexOf(":");
    if (sepIndex === -1) continue;
    const key = line.slice(0, sepIndex).trim().toLowerCase();
    const val = parseSafeNonNegInt(line.slice(sepIndex + 1));
    if (key && val !== null) {
      fields.set(key, val);
    }
  }

  const getField = (...keys) => {
    for (const key of keys) {
      if (fields.has(key)) return fields.get(key);
    }
    return null;
  };

  const toBytes = (pages) => (pages === null ? null : pages * pageSizeBytes);

  const pagesFree = getField("pages free");
  const pagesActive = getField("pages active");
  const pagesInactive = getField("pages inactive");
  const pagesSpeculative = getField("pages speculative");
  const pagesWired = getField("pages wired down");
  const pagesPurgeable = getField("pages purgeable");
  const pagesAnonymous = getField("anonymous pages");
  const pagesFileBacked = getField("file-backed pages");
  const pagesCompressed = getField("pages stored in compressor");
  const compressorOccupiedPages = getField("pages occupied by compressor");
  const pageouts = getField("pageouts");
  const swapins = getField("swapins");
  const swapouts = getField("swapouts");

  let appMemoryBytes = null;
  let physicalUsedEstimateBytes = null;
  let usedFormula = null;

  if (pagesAnonymous !== null) {
    const appPages = Math.max(0, pagesAnonymous - (pagesPurgeable ?? 0));
    appMemoryBytes = appPages * pageSizeBytes;
    if (pagesWired !== null && compressorOccupiedPages !== null) {
      physicalUsedEstimateBytes = (appPages + pagesWired + compressorOccupiedPages) * pageSizeBytes;
      usedFormula = "activity_monitor_app_wired_compressor";
    }
  } else if (pagesActive !== null && pagesWired !== null && compressorOccupiedPages !== null) {
    physicalUsedEstimateBytes = (pagesActive + pagesWired + compressorOccupiedPages) * pageSizeBytes;
    usedFormula = "active_wired_compressor";
  }

  return {
    pageSizeBytes,
    pagesFree,
    pagesActive,
    pagesInactive,
    pagesSpeculative,
    pagesWired,
    pagesPurgeable,
    pagesAnonymous,
    pagesFileBacked,
    pagesCompressed,
    compressorOccupiedPages,
    pageouts,
    swapins,
    swapouts,
    freeBytes: toBytes(pagesFree),
    activeBytes: toBytes(pagesActive),
    inactiveBytes: toBytes(pagesInactive),
    speculativeBytes: toBytes(pagesSpeculative),
    wiredBytes: toBytes(pagesWired),
    purgeableBytes: toBytes(pagesPurgeable),
    anonymousBytes: toBytes(pagesAnonymous),
    fileBackedBytes: toBytes(pagesFileBacked),
    appMemoryBytes,
    compressedBytes: toBytes(compressorOccupiedPages),
    uncompressedStoredBytes: toBytes(pagesCompressed),
    physicalUsedEstimateBytes,
    usedFormula,
  };
}

/**
 * Parses `sysctl -n vm.swapusage` output:
 * e.g. `total = 2048.00M  used = 1024.50M  free = 1023.50M  (encrypted)`
 */
export function parseSwapUsage(stdout) {
  const empty = {
    totalBytes: null,
    usedBytes: null,
    freeBytes: null,
    encrypted: null,
  };
  if (typeof stdout !== "string" || !stdout.trim()) {
    return empty;
  }

  const totalMatch = stdout.match(/\btotal\s*=\s*([0-9.,]+[A-Za-z]*)/i);
  const usedMatch = stdout.match(/\bused\s*=\s*([0-9.,]+[A-Za-z]*)/i);
  const freeMatch = stdout.match(/\bfree\s*=\s*([0-9.,]+[A-Za-z]*)/i);

  return {
    totalBytes: totalMatch ? parseSizeToBytes(totalMatch[1]) : null,
    usedBytes: usedMatch ? parseSizeToBytes(usedMatch[1]) : null,
    freeBytes: freeMatch ? parseSizeToBytes(freeMatch[1]) : null,
    encrypted: /\(encrypted\)/i.test(stdout)
      ? true
      : /\(unencrypted\)/i.test(stdout)
        ? false
        : null,
  };
}

/**
 * Parses `sysctl -n kern.memorystatus_vm_pressure_level`
 * macOS verified kernel pressure levels:
 * 1 = Normal (正常), 2 = Warn (偏高), 4 = Critical (严重).
 */
export function parseKernelPressureLevel(stdout) {
  if (typeof stdout !== "string" || !stdout.trim()) {
    return { kernelLevel: null, severity: "unknown", label: "未知" };
  }
  const n = parseSafeNonNegInt(stdout.trim());
  if (n === 1) return { kernelLevel: 1, severity: "normal", label: "正常 (Kernel Level 1)" };
  if (n === 2) return { kernelLevel: 2, severity: "warning", label: "偏高 (Kernel Level 2)" };
  if (n === 4) return { kernelLevel: 4, severity: "danger", label: "严重 (Kernel Level 4)" };
  return { kernelLevel: null, severity: "unknown", label: "未知" };
}

/**
 * Parses `memory_pressure -Q` output (stripping ANSI escape sequences if present).
 * Returns ONLY `freePercent` (系统空闲/可用内存占比).
 */
export function parseMemoryPressureOutput(stdout) {
  if (typeof stdout !== "string" || !stdout.trim()) {
    return { freePercent: null };
  }
  const clean = stdout.replace(/\x1b\[[0-9;]*m/g, "");
  const match = clean.match(/System-wide memory free percentage:\s*(\d+(?:\.\d+)?)%/i);
  if (!match) {
    return { freePercent: null };
  }
  const freePercent = Number(match[1]);
  if (!Number.isFinite(freePercent) || freePercent < 0 || freePercent > 100) {
    return { freePercent: null };
  }
  return {
    freePercent: Number(freePercent.toFixed(1)),
  };
}

/**
 * Sanitizes process executable short name (`ucomm`) so no directory path body,
 * CLI flags, control chars, or secrets ever survive into memory or storage.
 * Also reports `ucomm15Hit` when the raw `ucomm` length equals Darwin's 15/16-char `p_comm` ceiling.
 */
export function sanitizeProcessName(rawName) {
  if (typeof rawName !== "string") {
    return { name: "未知进程", truncated: false, ucomm15Hit: false };
  }
  const rawTrimmed = rawName.replace(/[\x00-\x1f\x7f]/g, "").trim();
  if (!rawTrimmed) {
    return { name: "未知进程", truncated: false, ucomm15Hit: false };
  }

  let cleaned = rawTrimmed;
  if (cleaned.includes("/") || cleaned.includes("\\")) {
    const normalized = cleaned.replace(/\\/g, "/");
    const lastSlash = normalized.lastIndexOf("/");
    cleaned = normalized.slice(lastSlash + 1).trim();
  }

  const flagIdx = cleaned.search(/\s--?[A-Za-z0-9]/);
  if (flagIdx > 0) {
    cleaned = cleaned.slice(0, flagIdx).trim();
  }

  cleaned = cleaned.replace(/^\((.+)\)$/, "$1").trim();

  if (!cleaned) {
    return { name: "未知进程", truncated: false, ucomm15Hit: false };
  }

  const ucomm15Hit = rawTrimmed.length === 15 || rawTrimmed.length === 16;

  let fullSafeName = cleaned;
  if (fullSafeName.length > 16384) {
    fullSafeName = fullSafeName.slice(0, 16384);
  }

  let truncated = false;
  if (cleaned.length > LIMITS.MAX_PROCESS_NAME_LENGTH) {
    cleaned = cleaned.slice(0, LIMITS.MAX_PROCESS_NAME_LENGTH);
    truncated = true;
  }

  return { name: cleaned, fullSafeName, truncated, ucomm15Hit };
}

/**
 * Normalizes macOS BSD `ps` `lstart` tokens:
 * - Canonical C-locale: `Mon Dec 23 02:00:00 2026` -> `2026-12-23T02:00:00`
 * - Localized numeric/CJK month fallback: `12` or `12月` -> `2026-12-23T02:00:00`
 */
export function normalizeLstart(monthToken, dayToken, timeToken, yearToken) {
  let month = MONTHS[monthToken] || null;
  if (!month && typeof monthToken === "string") {
    const numMatch = monthToken.match(/^(\d{1,2})月?$/);
    if (numMatch) {
      const mNum = Number(numMatch[1]);
      if (mNum >= 1 && mNum <= 12) {
        month = String(mNum).padStart(2, "0");
      }
    }
  }
  if (!month) return null;
  const cleanDay = String(dayToken || "").replace(/日$/, "");
  if (!/^\d{1,2}$/.test(cleanDay)) return null;
  if (!/^\d{2}:\d{2}:\d{2}$/.test(timeToken)) return null;
  if (!/^\d{4}$/.test(yearToken)) return null;
  const day = cleanDay.padStart(2, "0");
  return `${yearToken}-${month}-${day}T${timeToken}`;
}

/**
 * Parses `ps -axo pid=,ppid=,rss=,pcpu=,lstart=,ucomm=` (preferred) OR legacy 5-column
 * `ps -axo pid=,ppid=,rss=,lstart=,ucomm=` output.
 * Handles canonical C-locale `lstart`, localized CJK `lstart` fallback, and exiting `-` `lstart` rows.
 */
export function parsePsOutput(stdout) {
  if (typeof stdout !== "string" || !stdout.trim()) {
    return { processes: [], parseSkippedLines: 0 };
  }

  const processes = [];
  const seenKeys = new Set();
  let parseSkippedLines = 0;

  const lines = stdout.split(/\r?\n/);

  // 6-column with pcpu: <pid> <ppid> <rss_kib> <pcpu> <Weekday> <Month> <DD> <HH:MM:SS> <YYYY> <ucomm...>
  const fullLstartWithCpuRegex =
    /^\s*(\d+)\s+(\d+)\s+(\d+|-)\s+(\d+(?:[.,]\d+)?|-)\s+(\S+)\s+(\S+)\s+(\d{1,2}日?)\s+(\d{2}:\d{2}:\d{2})\s+(\d{4})\s+(.+?)\s*$/;
  // Legacy 5-column without pcpu: <pid> <ppid> <rss_kib> <Weekday> <Month> <DD> <HH:MM:SS> <YYYY> <ucomm...>
  const fullLstartLegacyRegex =
    /^\s*(\d+)\s+(\d+)\s+(\d+|-)\s+(\S+)\s+(\S+)\s+(\d{1,2}日?)\s+(\d{2}:\d{2}:\d{2})\s+(\d{4})\s+(.+?)\s*$/;
  // Dash lstart with pcpu: <pid> <ppid> <rss_kib> <pcpu> - <ucomm...>
  const dashLstartWithCpuRegex =
    /^\s*(\d+)\s+(\d+)\s+(\d+|-)\s+(\d+(?:[.,]\d+)?|-)\s+-\s+(.+?)\s*$/;
  // Legacy dash lstart without pcpu: <pid> <ppid> <rss_kib> - <ucomm...>
  const dashLstartLegacyRegex = /^\s*(\d+)\s+(\d+)\s+(\d+|-)\s+-\s+(.+?)\s*$/;

  for (const line of lines) {
    if (!line.trim()) continue;
    let pid = null;
    let ppid = null;
    let rssKiB = null;
    let cpuPercent = null;
    let startSignature = null;
    let rawComm = null;

    const mCpu = line.match(fullLstartWithCpuRegex);
    if (mCpu) {
      pid = parseSafeNonNegInt(mCpu[1]);
      ppid = parseSafeNonNegInt(mCpu[2]);
      rssKiB = mCpu[3] === "-" ? null : parseSafeNonNegInt(mCpu[3]);
      cpuPercent = mCpu[4] === "-" ? null : parseSafeNonNegFloat(mCpu[4]);
      startSignature = normalizeLstart(mCpu[6], mCpu[7], mCpu[8], mCpu[9]);
      rawComm = mCpu[10];
      if (!startSignature) {
        parseSkippedLines += 1;
        continue;
      }
    } else {
      const mLeg = line.match(fullLstartLegacyRegex);
      if (mLeg) {
        pid = parseSafeNonNegInt(mLeg[1]);
        ppid = parseSafeNonNegInt(mLeg[2]);
        rssKiB = mLeg[3] === "-" ? null : parseSafeNonNegInt(mLeg[3]);
        cpuPercent = null;
        startSignature = normalizeLstart(mLeg[5], mLeg[6], mLeg[7], mLeg[8]);
        rawComm = mLeg[9];
        if (!startSignature) {
          parseSkippedLines += 1;
          continue;
        }
      } else {
        const dCpu = line.match(dashLstartWithCpuRegex);
        if (dCpu) {
          pid = parseSafeNonNegInt(dCpu[1]);
          ppid = parseSafeNonNegInt(dCpu[2]);
          rssKiB = dCpu[3] === "-" ? null : parseSafeNonNegInt(dCpu[3]);
          cpuPercent = dCpu[4] === "-" ? null : parseSafeNonNegFloat(dCpu[4]);
          startSignature = null;
          rawComm = dCpu[5];
        } else {
          const dLeg = line.match(dashLstartLegacyRegex);
          if (!dLeg) {
            parseSkippedLines += 1;
            continue;
          }
          pid = parseSafeNonNegInt(dLeg[1]);
          ppid = parseSafeNonNegInt(dLeg[2]);
          rssKiB = dLeg[3] === "-" ? null : parseSafeNonNegInt(dLeg[3]);
          cpuPercent = null;
          startSignature = null;
          rawComm = dLeg[4];
        }
      }
    }

    if (pid === null || ppid === null) {
      parseSkippedLines += 1;
      continue;
    }

    const { name, fullSafeName, truncated, ucomm15Hit } = sanitizeProcessName(rawComm);
    const safeStart = startSignature || "unknown-start";
    const processKey = `${pid}@${safeStart}`;
    if (seenKeys.has(processKey)) {
      continue;
    }
    seenKeys.add(processKey);

    processes.push({
      pid,
      ppid,
      rssBytes: rssKiB === null ? null : rssKiB * KIB,
      cpuPercent,
      startSignature,
      processKey,
      name,
      fullSafeName: truncated ? fullSafeName : name,
      rawNameTruncated: truncated,
      ucomm15Hit,
    });
  }

  return { processes, parseSkippedLines };
}
