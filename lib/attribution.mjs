/**
 * Process tree builder, granular Harness & runtime attribution engine, 15-char macOS `ucomm`
 * truncation handler, honest `unknown` sub-classifier, PID-reuse-safe growth tracker, and
 * normalized whole-machine CPU attribution for orca-hardfire (0.1.2-rc.1+hardfire).
 *
 * Key Invariants:
 * 1. Process identity is ALWAYS `processKey = "${pid}@${startSignature}"` (never bare PID).
 * 2. Reliably distinguishes by short `ucomm` + parent-child tree:
 *    - `orca_runtime` (`orca-runtime`, `orca-worker`, `orca helper (pl`, explicit runtime helpers)
 *    - `codex` (`Codex`, `Codex (Aperitif`, `Codex (Aperitif)`, `Codex Helper (Re`, `codex-*`, + child executors)
 *    - `dsh` (`DeepSeek Harness`, `DeepSeek Harnes`, `dsh`, `dsh-*`, `deepseek-*`, + child executors)
 *    - `wechat_devtools` (`wechatwebdevtool`, `wechatwebdevtoo`, `微信开发者工具`, + child `nwjs`/helper executors)
 *    - `claude_code`, `agy`, `other_agent`, `ade`, `browser`, `build_sim`, `system`, and `unknown`.
 * 3. NEVER guesses generic `node`/`python`/`python3`/`bash`/`zsh` without a verified Harness ancestor:
 *    standalone or editor-terminal `node`/`python` stay honestly in `unknown` (`独立 Node / Py` /
 *    `Electron / 终端` / `其他未知`) and remain fully expandable in both Memory & CPU rankings!
 * 4. Strict non-duplication conservation for BOTH Memory RSS AND Normalized CPU %:
 *    - `sum(categoryTotals[*].rssBytes) === sum(uniqueProcesses.selfRssBytes)`
 *    - `sum(categoryTotals[*].cpuNormPct) === totalNormalizedCpuPercent <= 100`
 * 5. Uses ONLY authorized `ucomm` + `pid`/`ppid` parent-child relations — NEVER reads CLI flags,
 *    chat contents, env vars, file paths, or secrets.
 */

import { CATEGORIES, CATEGORY_ORDER, LIMITS, UNKNOWN_SUBGROUPS } from "./constants.mjs";

const SYSTEM_EXACT = new Set([
  "kernel_task",
  "launchd",
  "windowserver",
  "mds",
  "mds_stores",
  "mdworker",
  "mdworker_shared",
  "finder",
  "dock",
  "systemuiserver",
  "controlcenter",
  "spotlight",
  "logd",
  "cfprefsd",
  "distnoted",
  "coreaudiod",
  "bluetoothd",
  "airportd",
  "usereventagent",
  "notifyd",
  "trustd",
  "securityd",
  "powerd",
  "thermald",
  "hidd",
  "loginwindow",
  "coreservicesd",
  "coreservicesuia",
  "fseventsd",
  "syspolicyd",
  "backupd",
  "cloudd",
  "bird",
  "nsurlsessiond",
  "rapportd",
  "sharingd",
  "apsd",
  "runningboardd",
  "watchdogd",
  "syslogd",
  "configd",
  "opendirectoryd",
  "corebrightnessd",
  "mediaremoted",
  "usernoted",
  "notificationcenter",
  "notificationcen",
]);

const ORCA_RUNTIME_EXACT = new Set([
  "orca-runtime",
  "orca-runtime-wo",
  "orca-runtime-worker",
  "orca-runtime-he",
  "orca-runtime-helper",
  "orca-worker",
  "orca helper (plugin)",
  "orca helper (pl",
]);

const ADE_EXACT = new Set([
  "orca",
  "orca helper",
  "orca helper (renderer)",
  "orca helper (re",
  "orca helper (gpu)",
  "orca helper (gp",
  "code",
  "code helper",
  "code helper (renderer)",
  "code helper (re",
  "code helper (gpu)",
  "code helper (plugin)",
  "code - insiders",
  "code - insiders helper",
  "cursor",
  "cursor helper",
  "cursor helper (renderer)",
  "cursor helper (gpu)",
  "windsurf",
  "windsurf helper",
  "trae",
  "trae helper",
  "kiro",
  "kiro helper",
  "zed",
  "zed-editor",
  "xcode",
  "idea",
  "webstorm",
  "pycharm",
  "goland",
  "clion",
  "rubymine",
  "rider",
  "datagrip",
  "nvim",
  "vim",
  "neovide",
  "helix",
  "hx",
  "emacs",
  "sublime text",
  "sublime_text",
  "nova",
  "fleet",
]);

const ADE_LANGUAGE_SERVERS = new Set([
  "tsserver",
  "rust-analyzer",
  "gopls",
  "pyright-langserver",
  "pyright-langser",
  "basedpyright-la",
  "clangd",
  "sourcekit-lsp",
  "eslint_d",
  "biome",
  "jdtls",
  "lua-language-server",
  "lua-language-se",
  "language_server",
  "language_server_macos",
  "language_server_macos_arm",
  "vscode-eslint-language-server",
  "vscode-eslint-l",
  "vscode-json-lan",
  "vscode-html-lan",
  "vscode-css-lang",
  "typescript-language-server",
  "typescript-lang",
]);

const ADE_LSP_PREFIXES_15 = [
  "language_server",
  "typescript-lang",
  "pyright-langser",
  "basedpyright-la",
  "lua-language-se",
  "vscode-eslint-l",
  "vscode-json-lan",
  "vscode-html-lan",
  "vscode-css-lang",
];

// Specific Harness executables (strictly separated; NEVER matches generic `node`/`python3`/`bash`)
const CODEX_EXACT = new Set([
  "codex",
  "codex-cli",
  "codex-agent",
  "codex-rs",
  "codex-darwin",
  "codex-helper",
  "codex helper",
  "codex helper (re",
  "codex helper (gp",
  "codex helper (renderer)",
  "codex helper (gpu)",
  "codex-mcp",
  "codex-exec",
  "codex-worker",
  "codex desktop",
  "codex app",
  "codex (aperitif",
  "codex (aperitif)",
  "openai-codex",
]);

const CLAUDE_CODE_EXACT = new Set([
  "claude",
  "claude-code",
  "claude-cli",
  "claude-agent",
  "claude-mcp",
  "claude-desktop",
  "claude helper",
  "claude helper (renderer)",
  "claude helper (re",
  "claude helper (gpu)",
  "claude helper (plugin)",
]);

const DSH_EXACT = new Set([
  "dsh",
  "dsh-cli",
  "dsh-agent",
  "dsh-harness",
  "dsh-worker",
  "dsh-daemon",
  "dsh-exec",
  "dsh-runner",
  "deepseek-harnes",
  "deepseek-harness",
  "deepseek harnes",
  "deepseek harness",
  "deepseek_harnes",
  "deepseek_harness",
  "deepseek-agent",
  "deepseek-cli",
  "deepseek-worker",
  "deepseek-exec",
  "deepseek-mcp",
  "deepseek helper",
]);

const AGY_EXACT = new Set([
  "agy",
  "agy-cli",
  "agy-agent",
  "agy-worker",
  "agy-daemon",
  "agy-exec",
  "antigravity",
  "antigravity-cli",
  "antigravity-helper",
  "antigravity-hel",
  "antigravity helper",
  "antigravity hel",
  "antigravity helper (renderer)",
  "antigravity helper (gpu)",
  "jetski",
  "jetski-agent",
  "jetski-worker",
]);

const OTHER_AGENT_EXACT = new Set([
  "aider",
  "opencode",
  "gemini-cli",
  "kimi",
  "kimi-cli",
  "kimi-code",
  "goose",
  "openhands",
  "cline",
  "amp",
  "devin-cli",
  "swe-agent",
  "agent-harness",
]);

const HARNESS_CATEGORIES = new Set(["codex", "claude_code", "dsh", "agy", "other_agent"]);

const WECHAT_DEVTOOLS_EXACT = new Set([
  "wechatwebdevtool",
  "wechatwebdevtoo",
  "wechatwebdevtools",
  "wechatdevtools",
  "wechatdevtool",
  "wechat devtools",
  "wechat devtool",
  "wechat-devtools",
  "wechatwebdev",
  "微信开发者工具",
  "wechatappex",
  "wechatappex hel",
  "wechatappex helper",
]);

const WECHAT_DEVTOOLS_CHILD_HELPERS = new Set([
  "nwjs",
  "nwjs helper",
  "nwjs helper (re",
  "nwjs helper (gp",
  "nwjs helper (renderer)",
  "nwjs helper (gpu)",
  "nwjs helper (plugin)",
  "wcc",
  "wcsc",
  "cli",
]);

const BROWSER_EXACT = new Set([
  "google chrome",
  "google chrome h",
  "google chrome he",
  "google chrome helper",
  "google chrome helper (renderer)",
  "google chrome helper (gpu)",
  "google chrome helper (plugin)",
  "safari",
  "safariviewservi",
  "com.apple.webki",
  "com.apple.webkit",
  "com.apple.webkit.webcontent",
  "com.apple.webkit.networking",
  "com.apple.webkit.gpu",
  "arc",
  "arc helper",
  "arc helper (renderer)",
  "arc helper (gpu)",
  "firefox",
  "plugin-container",
  "plugin-containe",
  "brave browser",
  "brave browser h",
  "brave browser helper",
  "microsoft edge",
  "microsoft edge h",
  "microsoft edge helper",
  "chromium",
  "chromium helper",
  "orion",
  "dia",
]);

const BUILD_SIM_EXACT = new Set([
  "xcodebuild",
  "swift",
  "swiftc",
  "swift-frontend",
  "clang",
  "clang++",
  "ld",
  "lld",
  "rustc",
  "cargo",
  "go",
  "javac",
  "gradle",
  "gradlew",
  "mvn",
  "bazel",
  "cmake",
  "ninja",
  "make",
  "esbuild",
  "swc",
  "webpack",
  "vite",
  "tsc",
  "docker",
  "dockerd",
  "com.docker.virt",
  "com.docker.virtualization",
  "com.docker.back",
  "com.docker.backend",
  "orbstack",
  "orbstack helper",
  "colima",
  "lima",
  "qemu-system-aar",
  "qemu-system-aarch64",
  "qemu-system-x86",
  "qemu-system-x86_64",
  "simulator",
  "coresimulatorse",
  "coresimulatorservice",
  "coresimulatorbr",
  "coresimulatorbridge",
  "launchd_sim",
  "simctl",
  "emulator",
  "virtualmachine",
]);

const PURE_RUNTIMES = new Set([
  "node",
  "nodejs",
  "python",
  "python3",
  "python3.11",
  "python3.12",
  "python3.13",
  "bun",
  "deno",
  "ruby",
  "perl",
  "php",
  "java",
  "npm",
  "pnpm",
  "yarn",
  "npx",
  "uv",
  "pip",
  "pip3",
]);

const SHELL_RUNTIMES = new Set([
  "bash",
  "zsh",
  "sh",
  "fish",
  "dash",
  "tcsh",
]);

const GENERIC_RUNTIMES = new Set([...PURE_RUNTIMES, ...SHELL_RUNTIMES]);

const TERMINALS = new Set([
  "terminal",
  "iterm2",
  "warp",
  "ghostty",
  "kitty",
  "alacritty",
  "wezterm-gui",
  "wezterm",
  "tmux",
  "screen",
]);

const ELECTRON_GENERIC = new Set([
  "electron",
  "electron helper",
  "electron helper (renderer)",
  "electron helper (re",
  "electron helper (gpu)",
]);

function normalizeName(name) {
  return String(name || "").trim().toLowerCase();
}

export function classifyUnknownSubgroup(name) {
  const lower = normalizeName(name);
  if (PURE_RUNTIMES.has(lower) || /^python\d+(?:\.\d+)?$/.test(lower)) {
    return "standalone_runtime";
  }
  if (
    TERMINALS.has(lower) ||
    SHELL_RUNTIMES.has(lower) ||
    ELECTRON_GENERIC.has(lower) ||
    lower.startsWith("electron helper")
  ) {
    return "electron_terminal";
  }
  return "other_unknown";
}

export function classifyDirect(name) {
  const lower = normalizeName(name);
  if (!lower || lower === "未知进程") {
    return { category: "unknown", confidence: "low", reason: "进程名缺失，保守标为未知" };
  }

  if (
    CODEX_EXACT.has(lower) ||
    lower.startsWith("codex-") ||
    lower.startsWith("codex_") ||
    lower.startsWith("codex (") ||
    lower.startsWith("codex helper")
  ) {
    return { category: "codex", confidence: "high", reason: "匹配 Codex Harness / 截断短名" };
  }
  if (
    CLAUDE_CODE_EXACT.has(lower) ||
    lower.startsWith("claude-code") ||
    lower.startsWith("claude helper") ||
    lower.startsWith("claude-") ||
    lower.startsWith("claude_")
  ) {
    return { category: "claude_code", confidence: "high", reason: "匹配 Claude Code Harness" };
  }
  if (
    DSH_EXACT.has(lower) ||
    lower.startsWith("dsh-") ||
    lower.startsWith("dsh_") ||
    lower.startsWith("deepseek-harnes") ||
    lower.startsWith("deepseek harnes") ||
    lower.startsWith("deepseek_harnes") ||
    lower.startsWith("deepseek-") ||
    lower.startsWith("deepseek helper")
  ) {
    return { category: "dsh", confidence: "high", reason: "匹配 DeepSeek Harness" };
  }
  if (
    AGY_EXACT.has(lower) ||
    lower.startsWith("agy-") ||
    lower.startsWith("agy_") ||
    lower.startsWith("antigravity") ||
    lower.startsWith("jetski-")
  ) {
    return { category: "agy", confidence: "high", reason: "匹配 AGY Harness" };
  }
  if (OTHER_AGENT_EXACT.has(lower) || lower.startsWith("kimi-")) {
    return { category: "other_agent", confidence: "high", reason: "匹配其他 Agent Harness / CLI" };
  }

  if (
    ORCA_RUNTIME_EXACT.has(lower) ||
    lower.startsWith("orca-runtime") ||
    lower.startsWith("orca-worker") ||
    lower.startsWith("orca helper (pl")
  ) {
    return { category: "orca_runtime", confidence: "high", reason: "匹配 orca-runtime 宿主/运行时" };
  }

  if (
    WECHAT_DEVTOOLS_EXACT.has(lower) ||
    lower.startsWith("wechatwebdev") ||
    lower.startsWith("wechatdevtool") ||
    lower.startsWith("wechat devtool") ||
    lower.startsWith("wechat-devtool") ||
    lower.startsWith("wechatappex") ||
    lower.includes("微信开发者工具")
  ) {
    return { category: "wechat_devtools", confidence: "high", reason: "匹配微信开发者工具 (wechatwebdevtool)" };
  }

  if (
    SYSTEM_EXACT.has(lower) ||
    lower.startsWith("com.apple.core") ||
    lower.startsWith("com.apple.audio") ||
    lower.startsWith("com.apple.hiser") ||
    lower.startsWith("notificationcen")
  ) {
    return { category: "system", confidence: "high", reason: "匹配 macOS 系统核心/守护进程" };
  }

  if (
    BROWSER_EXACT.has(lower) ||
    lower.startsWith("google chrome") ||
    lower.startsWith("brave browser") ||
    lower.startsWith("microsoft edge") ||
    lower.startsWith("com.apple.webki") ||
    lower.startsWith("arc helper") ||
    lower.startsWith("chromium helper")
  ) {
    return { category: "browser", confidence: "high", reason: "匹配浏览器进程" };
  }

  if (
    BUILD_SIM_EXACT.has(lower) ||
    lower.includes("coresimulator") ||
    lower.startsWith("qemu-system") ||
    lower.startsWith("com.apple.virtu") ||
    lower.startsWith("com.docker.") ||
    lower.startsWith("orbstack")
  ) {
    return { category: "build_sim", confidence: "high", reason: "匹配构建或虚拟化" };
  }

  if (
    ADE_EXACT.has(lower) ||
    lower.startsWith("orca helper") ||
    lower.startsWith("code helper") ||
    lower.startsWith("code - insiders") ||
    lower.startsWith("cursor helper") ||
    lower.startsWith("windsurf helper") ||
    lower.startsWith("trae helper") ||
    lower.startsWith("kiro helper")
  ) {
    return { category: "ade", confidence: "high", reason: "匹配 Orca / ADE 编辑器进程" };
  }

  if (ADE_LANGUAGE_SERVERS.has(lower) || ADE_LSP_PREFIXES_15.some((p) => lower.startsWith(p))) {
    return { category: "ade", confidence: "medium", reason: "匹配语言服务进程" };
  }

  if (TERMINALS.has(lower)) {
    return { category: "unknown", confidence: "low", reason: "终端宿主不直接推断为 Agent 或 ADE，标为未知" };
  }

  if (GENERIC_RUNTIMES.has(lower) || /^python\d+(?:\.\d+)?$/.test(lower)) {
    return {
      category: "unknown",
      confidence: "low",
      reason: "通用运行时（无明确 Harness 上级，绝不盲猜）",
    };
  }

  return { category: "unknown", confidence: "low", reason: "未命中明确规则，保守归为未知" };
}

/**
 * Classifies a full list of processes with parent-child tree construction,
 * granular Harness / orca-runtime / WeChat DevTools attribution, 15-char `ucomm` truncation metrics,
 * honest `unknownSubgroups`, PID-reuse-safe RSS & CPU delta calculation, and strict non-duplication.
 */
export function buildProcessAttribution(processes, options = {}) {
  const prevMap = options.previousProcessMap || new Map();
  const prevPidToKey = options.previousPidToKey || new Map();
  const elapsedMs = options.elapsedMs ?? null;
  const sleepJump = Boolean(options.sleepJump);
  const logicalCpuCount =
    typeof options.logicalCpuCount === "number" && options.logicalCpuCount > 0
      ? options.logicalCpuCount
      : null;

  const byPid = new Map();
  const nodesByKey = new Map();
  const pidReuseEvents = [];

  // First pass: calculate raw ps %CPU sum for diagnostic transparency.
  // Process ranking uses independent per-core normalization (`ps %CPU / logicalCpuCount`)
  // without rescaling or forcing alignment to whole-machine `os.cpus().times` delta.
  let rawTotalCpuSum = 0;
  let hasAnyCpu = false;
  if (logicalCpuCount) {
    for (const proc of processes || []) {
      if (typeof proc.cpuPercent === "number" && Number.isFinite(proc.cpuPercent) && proc.cpuPercent >= 0) {
        rawTotalCpuSum += proc.cpuPercent;
        hasAnyCpu = true;
      }
    }
  }
  const unclampedTotalCpuNorm =
    hasAnyCpu && logicalCpuCount ? rawTotalCpuSum / logicalCpuCount : null;
  const cpuClamped = false;

  for (const proc of processes || []) {
    const prevSameKey = prevMap.get(proc.processKey);
    const prevKeyForPid = prevPidToKey.get(proc.pid);
    const pidReused = Boolean(prevKeyForPid && prevKeyForPid !== proc.processKey);

    if (pidReused) {
      pidReuseEvents.push({
        pid: proc.pid,
        previousKey: prevKeyForPid,
        currentKey: proc.processKey,
        name: proc.name,
      });
    }

    let deltaRssBytes = null;
    let growthRateBytesPerMin = null;
    if (!sleepJump && !pidReused && prevSameKey && prevSameKey.rssBytes !== null && proc.rssBytes !== null) {
      deltaRssBytes = proc.rssBytes - prevSameKey.rssBytes;
      if (elapsedMs !== null && elapsedMs > 0) {
        growthRateBytesPerMin = Math.round((deltaRssBytes / elapsedMs) * 60000);
      }
    }

    const selfCpuRawPct =
      typeof proc.cpuPercent === "number" && Number.isFinite(proc.cpuPercent) && proc.cpuPercent >= 0
        ? proc.cpuPercent
        : null;
    const selfCpuNormPct =
      selfCpuRawPct !== null && logicalCpuCount
        ? selfCpuRawPct / logicalCpuCount
        : null;

    let deltaCpuNormPct = null;
    if (
      !sleepJump &&
      !pidReused &&
      prevSameKey &&
      prevSameKey.cpuNormPct !== null &&
      prevSameKey.cpuNormPct !== undefined &&
      selfCpuNormPct !== null
    ) {
      deltaCpuNormPct = selfCpuNormPct - prevSameKey.cpuNormPct;
    }

    const rawTrimmedLen = String(proc.name || "").trim().length;
    const ucomm15Hit = Boolean(proc.ucomm15Hit) || rawTrimmedLen === 15 || rawTrimmedLen === 16;

    const node = {
      pid: proc.pid,
      ppid: proc.ppid,
      name: proc.name,
      fullSafeName: typeof proc.fullSafeName === "string" && proc.fullSafeName ? proc.fullSafeName : proc.name,
      ucomm15Hit,
      startSignature: proc.startSignature,
      processKey: proc.processKey,
      selfRssBytes: proc.rssBytes,
      subtreeRssBytes: null,
      deltaRssBytes,
      subtreeDeltaRssBytes: null,
      growthRateBytesPerMin,
      selfCpuRawPct,
      selfCpuNormPct,
      subtreeCpuNormPct: null,
      deltaCpuNormPct,
      subtreeDeltaCpuNormPct: null,
      pidReused,
      category: "unknown",
      unknownSubgroup: null,
      attributionReason: "",
      attributionConfidence: "low",
      harnessCategory: null,
      agentAncestorKey: null,
      nestedWorkerDepth: 0,
      children: [],
      descendantCount: 0,
      missingRssInSubtree: 0,
    };

    nodesByKey.set(proc.processKey, node);
    if (!byPid.has(proc.pid)) {
      byPid.set(proc.pid, node);
    }
  }

  // Build parent-child edges while preventing self-loops and cycles
  const roots = [];
  const attachedParent = new Map();

  for (const node of nodesByKey.values()) {
    const parent = node.ppid !== node.pid ? byPid.get(node.ppid) : null;
    if (!parent) {
      roots.push(node);
      continue;
    }

    let cursor = parent;
    let createsCycle = false;
    const guard = new Set([node.processKey]);
    while (cursor) {
      if (guard.has(cursor.processKey)) {
        createsCycle = true;
        break;
      }
      guard.add(cursor.processKey);
      cursor = attachedParent.get(cursor.processKey) || null;
    }

    if (createsCycle) {
      roots.push(node);
    } else {
      parent.children.push(node);
      attachedParent.set(node.processKey, parent);
    }
  }

  const isGenericRuntime = (lower) =>
    GENERIC_RUNTIMES.has(lower) || /^python\d+(?:\.\d+)?$/.test(lower);

  const classifyRecursive = (node, context) => {
    const direct = classifyDirect(node.name);
    const lower = normalizeName(node.name);
    let category = direct.category;
    let reason = direct.reason;
    let confidence = direct.confidence;
    let harnessCategory = context.harnessCategory;
    let agentAncestorKey = context.agentAncestorKey;
    let nestedWorkerDepth = 0;

    if (HARNESS_CATEGORIES.has(category)) {
      harnessCategory = category;
      agentAncestorKey = node.processKey;
    } else if (context.harnessCategory) {
      if (category === "unknown") {
        category = context.harnessCategory;
        confidence = "high";
        nestedWorkerDepth = context.workerDepth + 1;
        const hLabel = CATEGORIES[context.harnessCategory]?.shortLabel || context.harnessCategory;
        reason =
          nestedWorkerDepth > 1
            ? `${hLabel} 嵌套子执行器（第 ${nestedWorkerDepth} 层，仅计自身一次）`
            : `${hLabel} 派生子执行器（仅计自身一次）`;
      } else if (category === "build_sim") {
        reason = `${reason}（由 ${CATEGORIES[context.harnessCategory]?.shortLabel || "Harness"} 触发，按构建/模拟单次计数）`;
      }
    } else if (
      context.wechatDevtoolsAncestor &&
      category === "unknown" &&
      !isGenericRuntime(lower) &&
      (WECHAT_DEVTOOLS_CHILD_HELPERS.has(lower) ||
        lower.startsWith("nwjs") ||
        lower.includes("helper") ||
        lower.includes("renderer"))
    ) {
      category = "wechat_devtools";
      confidence = "high";
      nestedWorkerDepth = context.workerDepth + 1;
      reason = "微信开发者工具派生子执行器（不盲猜独立 node/python）";
    } else if (
      context.orcaRuntimeAncestor &&
      category === "unknown" &&
      !isGenericRuntime(lower) &&
      (lower.includes("helper") ||
        lower.includes("worker") ||
        lower.includes("runtime") ||
        ADE_LSP_PREFIXES_15.some((p) => lower.startsWith(p)))
    ) {
      category = "orca_runtime";
      confidence = "high";
      nestedWorkerDepth = context.workerDepth + 1;
      reason = "orca-runtime 派生工作子执行器（通用 node/python 不盲归）";
    } else if (
      context.browserAncestor &&
      category === "unknown" &&
      (lower.includes("helper") || lower.endsWith(" h") || lower.endsWith(" he"))
    ) {
      category = "browser";
      confidence = "medium";
      nestedWorkerDepth = context.workerDepth + 1;
      reason = "继承浏览器父进程归属";
    } else if (context.buildSimAncestor && category === "unknown" && !isGenericRuntime(lower)) {
      category = "build_sim";
      confidence = "medium";
      reason = "继承构建/模拟器父进程归属";
    } else if (
      context.adeAncestor &&
      category === "unknown" &&
      !isGenericRuntime(lower) &&
      (lower.includes("helper") || ADE_LSP_PREFIXES_15.some((p) => lower.startsWith(p)))
    ) {
      category = "ade";
      confidence = "medium";
      reason = "继承 ADE 辅助进程归属（通用 node/python 不盲归）";
    }

    node.category = category;
    node.unknownSubgroup = category === "unknown" ? classifyUnknownSubgroup(node.name) : null;
    node.attributionReason = reason;
    node.attributionConfidence = confidence;
    node.harnessCategory = harnessCategory;
    node.agentAncestorKey = agentAncestorKey;
    node.nestedWorkerDepth = nestedWorkerDepth;

    const childContext = {
      harnessCategory,
      agentAncestorKey,
      workerDepth: HARNESS_CATEGORIES.has(direct.category)
        ? 0
        : context.harnessCategory || context.wechatDevtoolsAncestor || context.orcaRuntimeAncestor
          ? nestedWorkerDepth
          : 0,
      orcaRuntimeAncestor: context.orcaRuntimeAncestor || category === "orca_runtime",
      wechatDevtoolsAncestor: context.wechatDevtoolsAncestor || category === "wechat_devtools",
      browserAncestor: context.browserAncestor || category === "browser",
      buildSimAncestor: context.buildSimAncestor || category === "build_sim",
      adeAncestor: context.adeAncestor || category === "ade",
    };

    for (const child of node.children) {
      classifyRecursive(child, childContext);
    }
  };

  for (const root of roots) {
    classifyRecursive(root, {
      harnessCategory: null,
      agentAncestorKey: null,
      workerDepth: 0,
      orcaRuntimeAncestor: false,
      wechatDevtoolsAncestor: false,
      browserAncestor: false,
      buildSimAncestor: false,
      adeAncestor: false,
    });
  }

  // Bottom-up subtree aggregation (each process counted ONCE)
  const aggregateSubtree = (node) => {
    let sumRss = node.selfRssBytes !== null ? node.selfRssBytes : null;
    let sumDelta = node.deltaRssBytes !== null ? node.deltaRssBytes : null;
    let sumCpu = node.selfCpuNormPct !== null ? node.selfCpuNormPct : null;
    let sumDeltaCpu = node.deltaCpuNormPct !== null ? node.deltaCpuNormPct : null;
    let descendants = 0;
    let missingCount = node.selfRssBytes === null ? 1 : 0;

    for (const child of node.children) {
      aggregateSubtree(child);
      descendants += 1 + child.descendantCount;
      missingCount += child.missingRssInSubtree;
      if (child.subtreeRssBytes !== null) {
        sumRss = (sumRss ?? 0) + child.subtreeRssBytes;
      }
      if (child.subtreeDeltaRssBytes !== null) {
        sumDelta = (sumDelta ?? 0) + child.subtreeDeltaRssBytes;
      }
      if (child.subtreeCpuNormPct !== null) {
        sumCpu = (sumCpu ?? 0) + child.subtreeCpuNormPct;
      }
      if (child.subtreeDeltaCpuNormPct !== null) {
        sumDeltaCpu = (sumDeltaCpu ?? 0) + child.subtreeDeltaCpuNormPct;
      }
    }

    node.subtreeRssBytes = sumRss;
    node.subtreeDeltaRssBytes = sumDelta;
    node.subtreeCpuNormPct = sumCpu;
    node.subtreeDeltaCpuNormPct = sumDeltaCpu;
    node.descendantCount = descendants;
    node.missingRssInSubtree = missingCount;

    node.children.sort((a, b) => (b.subtreeRssBytes ?? -1) - (a.subtreeRssBytes ?? -1));
  };

  for (const root of roots) {
    aggregateSubtree(root);
  }

  // Strict non-duplicating category totals for BOTH Memory RSS and Normalized CPU %
  const categoryTotals = {};
  for (const catId of CATEGORY_ORDER) {
    const meta = CATEGORIES[catId];
    categoryTotals[catId] = {
      id: catId,
      label: meta.label,
      shortLabel: meta.shortLabel,
      displayLabel: meta.displayLabel || meta.shortLabel,
      isHarness: Boolean(meta.isHarness),
      rssBytes: null,
      deltaRssBytes: null,
      cpuNormPct: null,
      deltaCpuNormPct: null,
      processCount: 0,
      missingRssCount: 0,
    };
  }

  const unknownSubgroupTotals = {};
  for (const [subId, meta] of Object.entries(UNKNOWN_SUBGROUPS)) {
    unknownSubgroupTotals[subId] = {
      id: subId,
      label: meta.label,
      shortLabel: meta.shortLabel,
      parentCategory: "unknown",
      rssBytes: null,
      deltaRssBytes: null,
      cpuNormPct: null,
      deltaCpuNormPct: null,
      processCount: 0,
      instances: [],
      cpuInstances: [],
    };
  }

  let totalEstimatedRssBytes = null;
  let totalDeltaRssBytes = null;
  let totalNormalizedCpuPercent = null;
  let missingRssProcessCount = 0;

  const ucommTruncationStats = {
    truncatedProcessCount: 0,
    truncatedRssBytes: 0,
    recognizedCount: 0,
    recognizedRssBytes: 0,
    unknownCount: 0,
    unknownRssBytes: 0,
  };

  for (const node of nodesByKey.values()) {
    const bucket = categoryTotals[node.category] || categoryTotals.unknown;
    bucket.processCount += 1;
    if (node.selfRssBytes !== null) {
      bucket.rssBytes = (bucket.rssBytes ?? 0) + node.selfRssBytes;
      totalEstimatedRssBytes = (totalEstimatedRssBytes ?? 0) + node.selfRssBytes;
    } else {
      bucket.missingRssCount += 1;
      missingRssProcessCount += 1;
    }

    if (node.deltaRssBytes !== null) {
      bucket.deltaRssBytes = (bucket.deltaRssBytes ?? 0) + node.deltaRssBytes;
      totalDeltaRssBytes = (totalDeltaRssBytes ?? 0) + node.deltaRssBytes;
    }

    if (node.selfCpuNormPct !== null) {
      bucket.cpuNormPct = (bucket.cpuNormPct ?? 0) + node.selfCpuNormPct;
      totalNormalizedCpuPercent = (totalNormalizedCpuPercent ?? 0) + node.selfCpuNormPct;
    }
    if (node.deltaCpuNormPct !== null) {
      bucket.deltaCpuNormPct = (bucket.deltaCpuNormPct ?? 0) + node.deltaCpuNormPct;
    }

    if (node.category === "unknown" && node.unknownSubgroup) {
      const subBucket = unknownSubgroupTotals[node.unknownSubgroup];
      if (subBucket) {
        subBucket.processCount += 1;
        if (node.selfRssBytes !== null) {
          subBucket.rssBytes = (subBucket.rssBytes ?? 0) + node.selfRssBytes;
        }
        if (node.deltaRssBytes !== null) {
          subBucket.deltaRssBytes = (subBucket.deltaRssBytes ?? 0) + node.deltaRssBytes;
        }
        if (node.selfCpuNormPct !== null) {
          subBucket.cpuNormPct = (subBucket.cpuNormPct ?? 0) + node.selfCpuNormPct;
        }
        if (node.deltaCpuNormPct !== null) {
          subBucket.deltaCpuNormPct = (subBucket.deltaCpuNormPct ?? 0) + node.deltaCpuNormPct;
        }
      }
    }

    if (node.ucomm15Hit) {
      ucommTruncationStats.truncatedProcessCount += 1;
      const rss = node.selfRssBytes ?? 0;
      ucommTruncationStats.truncatedRssBytes += rss;
      if (node.category === "unknown") {
        ucommTruncationStats.unknownCount += 1;
        ucommTruncationStats.unknownRssBytes += rss;
      } else {
        ucommTruncationStats.recognizedCount += 1;
        ucommTruncationStats.recognizedRssBytes += rss;
      }
    }
  }

  const displayRoots = [];
  for (const root of roots) {
    const lower = normalizeName(root.name);
    if ((root.pid === 1 || lower === "launchd") && root.children.length > 0) {
      displayRoots.push({
        ...root,
        children: [],
        descendantCount: 0,
        subtreeRssBytes: root.selfRssBytes,
        subtreeDeltaRssBytes: root.deltaRssBytes,
        subtreeCpuNormPct: root.selfCpuNormPct,
        subtreeDeltaCpuNormPct: root.deltaCpuNormPct,
      });
      for (const child of root.children) {
        displayRoots.push(child);
      }
    } else {
      displayRoots.push(root);
    }
  }

  displayRoots.sort((a, b) => (b.subtreeRssBytes ?? -1) - (a.subtreeRssBytes ?? -1));

  const formatRankItem = (n) => ({
    processKey: n.processKey,
    pid: n.pid,
    name: n.name,
    category: n.category,
    categoryLabel: CATEGORIES[n.category]?.shortLabel || "未知",
    categoryFullLabel: CATEGORIES[n.category]?.label || "未知",
    selfRssBytes: n.selfRssBytes,
    subtreeRssBytes: n.subtreeRssBytes,
    deltaRssBytes: n.subtreeDeltaRssBytes,
    selfCpuNormPct: n.selfCpuNormPct !== null ? Number(n.selfCpuNormPct.toFixed(2)) : null,
    subtreeCpuNormPct: n.subtreeCpuNormPct !== null ? Number(n.subtreeCpuNormPct.toFixed(2)) : null,
    deltaCpuNormPct: n.subtreeDeltaCpuNormPct !== null ? Number(n.subtreeDeltaCpuNormPct.toFixed(2)) : null,
    growthRateBytesPerMin:
      elapsedMs && elapsedMs > 0 && !sleepJump && n.subtreeDeltaRssBytes !== null
        ? Math.round((n.subtreeDeltaRssBytes / elapsedMs) * 60000)
        : null,
    descendantCount: n.descendantCount,
    attributionReason: n.attributionReason,
  });

  const topByRss = displayRoots
    .filter((n) => n.subtreeRssBytes !== null && n.subtreeRssBytes > 0)
    .slice(0, LIMITS.MAX_TOP_GROWERS)
    .map(formatRankItem);

  const topGrowers = displayRoots
    .filter((n) => n.subtreeDeltaRssBytes !== null && n.subtreeDeltaRssBytes > 0)
    .sort((a, b) => (b.subtreeDeltaRssBytes ?? 0) - (a.subtreeDeltaRssBytes ?? 0))
    .slice(0, LIMITS.MAX_TOP_GROWERS)
    .map(formatRankItem);

  const topByCpu = displayRoots
    .filter((n) => n.subtreeCpuNormPct !== null && n.subtreeCpuNormPct > 0)
    .sort((a, b) => (b.subtreeCpuNormPct ?? -1) - (a.subtreeCpuNormPct ?? -1))
    .slice(0, LIMITS.MAX_TOP_GROWERS)
    .map(formatRankItem);

  let remainingNodes = LIMITS.MAX_TREE_NODES;
  const serializeNode = (node) => {
    if (remainingNodes <= 0) return null;
    remainingNodes -= 1;

    const children = [];
    let truncatedChildrenCount = 0;
    for (const child of node.children) {
      if (remainingNodes <= 0) {
        truncatedChildrenCount += 1;
        continue;
      }
      const serialized = serializeNode(child);
      if (serialized) {
        children.push(serialized);
      } else {
        truncatedChildrenCount += 1;
      }
    }

    return {
      processKey: node.processKey,
      pid: node.pid,
      ppid: node.ppid,
      name: node.name,
      startSignature: node.startSignature,
      category: node.category,
      categoryLabel: CATEGORIES[node.category]?.shortLabel || "未知",
      attributionReason: node.attributionReason,
      attributionConfidence: node.attributionConfidence,
      selfRssBytes: node.selfRssBytes,
      subtreeRssBytes: node.subtreeRssBytes,
      deltaRssBytes: node.deltaRssBytes,
      subtreeDeltaRssBytes: node.subtreeDeltaRssBytes,
      selfCpuNormPct: node.selfCpuNormPct !== null ? Number(node.selfCpuNormPct.toFixed(2)) : null,
      subtreeCpuNormPct: node.subtreeCpuNormPct !== null ? Number(node.subtreeCpuNormPct.toFixed(2)) : null,
      pidReused: node.pidReused,
      nestedWorkerDepth: node.nestedWorkerDepth,
      descendantCount: node.descendantCount,
      missingRssInSubtree: node.missingRssInSubtree,
      truncatedChildrenCount,
      children,
    };
  };

  const tree = [];
  for (const root of displayRoots.slice(0, LIMITS.MAX_TREE_ROOTS)) {
    const serialized = serializeNode(root);
    if (serialized) tree.push(serialized);
  }

  const nextProcessMap = new Map();
  const nextPidToKey = new Map();
  for (const node of nodesByKey.values()) {
    nextProcessMap.set(node.processKey, {
      rssBytes: node.selfRssBytes,
      subtreeRssBytes: node.subtreeRssBytes,
      cpuNormPct: node.selfCpuNormPct,
      pid: node.pid,
      startSignature: node.startSignature,
    });
    nextPidToKey.set(node.pid, node.processKey);
  }

  const sanitizeShortName = (rawName) => {
    let s = String(rawName || "").replace(/[\x00-\x1f\x7f]/g, "").trim();
    if (!s) return "未知进程";
    if (s.includes("/") || s.includes("\\")) {
      const norm = s.replace(/\\/g, "/");
      s = norm.slice(norm.lastIndexOf("/") + 1).trim();
    }
    const flagIdx = s.search(/\s--?[A-Za-z0-9]/);
    if (flagIdx > 0) s = s.slice(0, flagIdx).trim();
    const eqIdx = s.search(/\s+[A-Za-z0-9_]+=\S+/);
    if (eqIdx > 0) s = s.slice(0, eqIdx).trim();
    if (!s) return "未知进程";
    return s.length > 32 ? `${s.slice(0, 31)}…` : s;
  };

  // Distinguish Host (`宿主`) vs Executor (`执行器`), resilient to 15-char ucomm truncation!
  const classifyRole = (node) => {
    const lower = normalizeName(node.name);
    const parent = attachedParent.get(node.processKey) || null;
    const sameCategoryChild = Boolean(parent && parent.category === node.category);
    const isTruncatedBrowserHelper =
      lower.startsWith("google chrome h") ||
      lower.startsWith("brave browser h") ||
      lower.startsWith("microsoft edge h") ||
      lower.startsWith("com.apple.webki") ||
      lower.startsWith("plugin-containe");

    if (
      sameCategoryChild ||
      node.nestedWorkerDepth > 0 ||
      isTruncatedBrowserHelper ||
      isGenericRuntime(lower) ||
      ADE_LANGUAGE_SERVERS.has(lower) ||
      ADE_LSP_PREFIXES_15.some((p) => lower.startsWith(p)) ||
      WECHAT_DEVTOOLS_CHILD_HELPERS.has(lower) ||
      lower.includes("helper") ||
      lower.startsWith("antigravity hel") ||
      lower.startsWith("antigravity-hel") ||
      lower.includes("renderer") ||
      lower.includes("worker") ||
      lower.includes("runner") ||
      lower.includes("daemon") ||
      lower.includes("exec") ||
      lower.includes("mcp") ||
      lower.includes("language") ||
      node.category === "build_sim"
    ) {
      return { role: "executor", roleLabel: "执行器" };
    }
    return { role: "host", roleLabel: "宿主" };
  };

  const categoryInstancesMap = new Map();
  for (const catId of CATEGORY_ORDER) {
    categoryInstancesMap.set(catId, []);
  }

  const collectSameCategoryDescendants = (node, targetCat, out) => {
    for (const child of node.children) {
      if (child.category === targetCat) {
        const cr = classifyRole(child);
        out.push({
          itemId: `ch-${child.pid}`,
          pid: child.pid,
          name: sanitizeShortName(child.name),
          fullName: child.fullSafeName || child.name,
          role: cr.role,
          roleLabel: cr.roleLabel,
          rssBytes: child.selfRssBytes,
          deltaRssBytes: child.deltaRssBytes,
          cpuNormPct: child.selfCpuNormPct !== null ? Number(child.selfCpuNormPct.toFixed(2)) : null,
          deltaCpuNormPct:
            child.deltaCpuNormPct !== null ? Number(child.deltaCpuNormPct.toFixed(2)) : null,
          depth: child.nestedWorkerDepth || 1,
        });
        collectSameCategoryDescendants(child, targetCat, out);
      }
    }
  };

  for (const node of nodesByKey.values()) {
    const parent = attachedParent.get(node.processKey) || null;
    const isCategoryRoot = !parent || parent.category !== node.category;
    if (!isCategoryRoot) continue;

    const r = classifyRole(node);
    const sameCatChildren = [];
    collectSameCategoryDescendants(node, node.category, sameCatChildren);
    const rssChildren = [...sameCatChildren].sort(
      (a, b) => ((b.rssBytes ?? -1) - (a.rssBytes ?? -1)) || a.pid - b.pid,
    );
    const cpuChildren = [...sameCatChildren].sort(
      (a, b) => ((b.cpuNormPct ?? -1) - (a.cpuNormPct ?? -1)) || a.pid - b.pid,
    );

    let instRss = node.selfRssBytes !== null ? node.selfRssBytes : null;
    let instDeltaRss = node.deltaRssBytes !== null ? node.deltaRssBytes : null;
    let instCpu = node.selfCpuNormPct !== null ? node.selfCpuNormPct : null;
    let instDeltaCpu = node.deltaCpuNormPct !== null ? node.deltaCpuNormPct : null;
    for (const ch of sameCatChildren) {
      if (ch.rssBytes !== null) instRss = (instRss ?? 0) + ch.rssBytes;
      if (ch.deltaRssBytes !== null) instDeltaRss = (instDeltaRss ?? 0) + ch.deltaRssBytes;
      if (ch.cpuNormPct !== null) instCpu = (instCpu ?? 0) + ch.cpuNormPct;
      if (ch.deltaCpuNormPct !== null) instDeltaCpu = (instDeltaCpu ?? 0) + ch.deltaCpuNormPct;
    }

    const instEntry = {
      itemId: `inst-${node.pid}`,
      pid: node.pid,
      name: sanitizeShortName(node.name),
      fullName: node.fullSafeName || node.name,
      role: r.role,
      roleLabel: r.roleLabel,
      selfRssBytes: node.selfRssBytes,
      rssBytes: instRss,
      deltaRssBytes: instDeltaRss,
      cpuNormPct: instCpu !== null ? Number(instCpu.toFixed(2)) : null,
      deltaCpuNormPct: instDeltaCpu !== null ? Number(instDeltaCpu.toFixed(2)) : null,
      childCount: sameCatChildren.length,
      allRssChildren: rssChildren,
      allCpuChildren: cpuChildren,
      children: rssChildren.slice(0, LIMITS.MAX_CHILDREN_PER_INSTANCE || 5),
      cpuChildren: cpuChildren.slice(0, LIMITS.MAX_CHILDREN_PER_INSTANCE || 5),
    };

    const list = categoryInstancesMap.get(node.category) || categoryInstancesMap.get("unknown");
    list.push(instEntry);
  }

  for (const catId of CATEGORY_ORDER) {
    const bucket = categoryTotals[catId];
    bucket.rssPercent =
      bucket.rssBytes !== null && totalEstimatedRssBytes !== null && totalEstimatedRssBytes > 0
        ? Number(((bucket.rssBytes / totalEstimatedRssBytes) * 100).toFixed(2))
        : null;
    bucket.cpuNormPct =
      bucket.cpuNormPct !== null ? Number(bucket.cpuNormPct.toFixed(2)) : null;
    bucket.deltaCpuNormPct =
      bucket.deltaCpuNormPct !== null ? Number(bucket.deltaCpuNormPct.toFixed(2)) : null;
    bucket.cpuSharePct =
      bucket.cpuNormPct !== null &&
      totalNormalizedCpuPercent !== null &&
      totalNormalizedCpuPercent > 0
        ? Number(((bucket.cpuNormPct / totalNormalizedCpuPercent) * 100).toFixed(2))
        : null;

    const allInsts = categoryInstancesMap.get(catId) || [];
    const maxInst = LIMITS.MAX_INSTANCES_PER_CATEGORY || 6;
    const sortedMemInsts = [...allInsts].sort(
      (a, b) => ((b.rssBytes ?? -1) - (a.rssBytes ?? -1)) || a.pid - b.pid,
    );
    const sortedCpuInsts = [...allInsts]
      .filter((i) => i.cpuNormPct !== null && i.cpuNormPct > 0)
      .sort((a, b) => ((b.cpuNormPct ?? -1) - (a.cpuNormPct ?? -1)) || a.pid - b.pid);
    bucket.allInstances = sortedMemInsts;
    bucket.allCpuInstances = sortedCpuInsts;
    bucket.instances = sortedMemInsts.slice(0, maxInst);
    bucket.cpuInstances = sortedCpuInsts.slice(0, maxInst);
    bucket.omittedInstanceCount = Math.max(0, allInsts.length - bucket.instances.length);
  }

  // Group unknown processes by shortName AND populate honest unknownSubgroupTotals instances
  const unknownGroupsMap = new Map();
  const subGroupByShortName = {
    standalone_runtime: new Map(),
    electron_terminal: new Map(),
    other_unknown: new Map(),
  };

  for (const node of nodesByKey.values()) {
    if (node.category !== "unknown") continue;
    const shortName = sanitizeShortName(node.name);
    const roleInfo = classifyRole(node);
    const subId = node.unknownSubgroup || "other_unknown";

    let grp = unknownGroupsMap.get(shortName);
    if (!grp) {
      grp = {
        name: shortName,
        subId,
        role: roleInfo.role,
        roleLabel: roleInfo.roleLabel,
        processCount: 0,
        rssBytes: null,
        deltaRssBytes: null,
        cpuNormPct: null,
        deltaCpuNormPct: null,
        samplePid: node.pid,
        maxInstanceRssBytes: -1,
      };
      unknownGroupsMap.set(shortName, grp);
    }
    grp.processCount += 1;
    if (node.selfRssBytes !== null) {
      grp.rssBytes = (grp.rssBytes ?? 0) + node.selfRssBytes;
      if (node.selfRssBytes > grp.maxInstanceRssBytes) {
        grp.maxInstanceRssBytes = node.selfRssBytes;
        grp.samplePid = node.pid;
      }
    }
    if (node.deltaRssBytes !== null) {
      grp.deltaRssBytes = (grp.deltaRssBytes ?? 0) + node.deltaRssBytes;
    }
    if (node.selfCpuNormPct !== null) {
      grp.cpuNormPct = (grp.cpuNormPct ?? 0) + node.selfCpuNormPct;
    }
    if (node.deltaCpuNormPct !== null) {
      grp.deltaCpuNormPct = (grp.deltaCpuNormPct ?? 0) + node.deltaCpuNormPct;
    }

    const subMap = subGroupByShortName[subId] || subGroupByShortName.other_unknown;
    const subKey =
      node.fullSafeName && node.fullSafeName.length > 64
        ? `${shortName}#pid${node.pid}`
        : shortName;
    let sGrp = subMap.get(subKey);
    if (!sGrp) {
      sGrp = {
        itemId: `unk-${subId}-${node.pid}`,
        pid: node.pid,
        name: shortName,
        fullName: node.fullSafeName || node.name,
        role: roleInfo.role,
        roleLabel: roleInfo.roleLabel,
        processCount: 0,
        rssBytes: null,
        deltaRssBytes: null,
        cpuNormPct: null,
        deltaCpuNormPct: null,
        children: [],
      };
      subMap.set(subKey, sGrp);
    }
    sGrp.processCount += 1;
    if (node.selfRssBytes !== null) {
      sGrp.rssBytes = (sGrp.rssBytes ?? 0) + node.selfRssBytes;
    }
    if (node.deltaRssBytes !== null) {
      sGrp.deltaRssBytes = (sGrp.deltaRssBytes ?? 0) + node.deltaRssBytes;
    }
    if (node.selfCpuNormPct !== null) {
      sGrp.cpuNormPct = (sGrp.cpuNormPct ?? 0) + node.selfCpuNormPct;
    }
    if (node.deltaCpuNormPct !== null) {
      sGrp.deltaCpuNormPct = (sGrp.deltaCpuNormPct ?? 0) + node.deltaCpuNormPct;
    }
  }

  for (const [subId, subBucket] of Object.entries(unknownSubgroupTotals)) {
    subBucket.rssPercent =
      subBucket.rssBytes !== null && totalEstimatedRssBytes !== null && totalEstimatedRssBytes > 0
        ? Number(((subBucket.rssBytes / totalEstimatedRssBytes) * 100).toFixed(2))
        : null;
    subBucket.cpuNormPct =
      subBucket.cpuNormPct !== null ? Number(subBucket.cpuNormPct.toFixed(2)) : null;
    subBucket.deltaCpuNormPct =
      subBucket.deltaCpuNormPct !== null ? Number(subBucket.deltaCpuNormPct.toFixed(2)) : null;
    subBucket.cpuSharePct =
      subBucket.cpuNormPct !== null &&
      totalNormalizedCpuPercent !== null &&
      totalNormalizedCpuPercent > 0
        ? Number(((subBucket.cpuNormPct / totalNormalizedCpuPercent) * 100).toFixed(2))
        : null;

    const rawItems = [...(subGroupByShortName[subId]?.values() || [])];
    const allSubMem = [...rawItems]
      .sort((a, b) => ((b.rssBytes ?? -1) - (a.rssBytes ?? -1)) || a.name.localeCompare(b.name))
      .map((item) => ({
        ...item,
        name: item.processCount > 1 ? `${item.name} ×${item.processCount}` : item.name,
        fullName:
          item.processCount > 1 && item.fullName === item.name
            ? `${item.fullName} ×${item.processCount}`
            : item.fullName || item.name,
        rssPercent:
          item.rssBytes !== null && totalEstimatedRssBytes !== null && totalEstimatedRssBytes > 0
            ? Number(((item.rssBytes / totalEstimatedRssBytes) * 100).toFixed(2))
            : null,
        cpuNormPct: item.cpuNormPct !== null ? Number(item.cpuNormPct.toFixed(2)) : null,
        deltaCpuNormPct:
          item.deltaCpuNormPct !== null ? Number(item.deltaCpuNormPct.toFixed(2)) : null,
      }));
    const allSubCpu = [...rawItems]
      .filter((item) => item.cpuNormPct !== null && item.cpuNormPct > 0)
      .sort((a, b) => ((b.cpuNormPct ?? -1) - (a.cpuNormPct ?? -1)) || a.name.localeCompare(b.name))
      .map((item) => ({
        ...item,
        name: item.processCount > 1 ? `${item.name} ×${item.processCount}` : item.name,
        fullName:
          item.processCount > 1 && item.fullName === item.name
            ? `${item.fullName} ×${item.processCount}`
            : item.fullName || item.name,
        cpuNormPct: Number(item.cpuNormPct.toFixed(2)),
        deltaCpuNormPct:
          item.deltaCpuNormPct !== null ? Number(item.deltaCpuNormPct.toFixed(2)) : null,
      }));
    subBucket.allInstances = allSubMem;
    subBucket.allCpuInstances = allSubCpu;
    subBucket.instances = allSubMem.slice(0, 5);
    subBucket.cpuInstances = allSubCpu.slice(0, 5);
  }

  const allUnknownGroups = [...unknownGroupsMap.values()]
    .sort((a, b) => ((b.rssBytes ?? -1) - (a.rssBytes ?? -1)) || a.name.localeCompare(b.name))
    .map(
      ({
        name,
        subId,
        role,
        roleLabel,
        processCount,
        rssBytes,
        deltaRssBytes,
        cpuNormPct,
        deltaCpuNormPct,
        samplePid,
      }) => ({
        name,
        subgroup: subId,
        subgroupLabel: UNKNOWN_SUBGROUPS[subId]?.shortLabel || "其他未知",
        role,
        roleLabel,
        processCount,
        rssBytes,
        rssPercent:
          rssBytes !== null && totalEstimatedRssBytes !== null && totalEstimatedRssBytes > 0
            ? Number(((rssBytes / totalEstimatedRssBytes) * 100).toFixed(2))
            : null,
        deltaRssBytes,
        cpuNormPct: cpuNormPct !== null ? Number(cpuNormPct.toFixed(2)) : null,
        deltaCpuNormPct: deltaCpuNormPct !== null ? Number(deltaCpuNormPct.toFixed(2)) : null,
        samplePid,
      }),
    );

  const maxUnknownItems = LIMITS.MAX_UNKNOWN_BREAKDOWN_ITEMS || 12;
  const unknownBreakdown = allUnknownGroups.slice(0, maxUnknownItems);
  const unknownOmitted = allUnknownGroups.slice(maxUnknownItems);
  const unknownBreakdownOmittedCount = unknownOmitted.reduce((s, g) => s + g.processCount, 0);
  const unknownBreakdownOmittedRssBytes = unknownOmitted.reduce((s, g) => s + (g.rssBytes || 0), 0);

  // Build Memory `displayGroups` + complete worker-side `detailIndex` (zero loss, on-demand paged!)
  const detailIndex = { mem: {}, cpu: {} };
  const displayGroups = [];
  for (const catId of CATEGORY_ORDER) {
    if (catId === "unknown") continue;
    const c = categoryTotals[catId];
    if (!c || c.rssBytes === null || c.rssBytes <= 0) continue;
    detailIndex.mem[c.id] = (c.allInstances || []).map((inst) => ({
      itemId: inst.itemId || `inst-${inst.pid}`,
      pid: inst.pid,
      name: inst.childCount > 0 ? `${inst.name} (+${inst.childCount})` : inst.name,
      fullName: inst.fullName || inst.name,
      childCount: inst.childCount || 0,
      role: inst.role,
      roleLabel: inst.roleLabel,
      rssBytes: inst.rssBytes,
      deltaRssBytes: inst.deltaRssBytes,
      children: (inst.allRssChildren || inst.children || []).map((ch) => ({
        itemId: ch.itemId || `ch-${ch.pid}`,
        pid: ch.pid,
        name: ch.name,
        fullName: ch.fullName || ch.name,
        role: ch.role,
        roleLabel: ch.roleLabel,
        rssBytes: ch.rssBytes,
        deltaRssBytes: ch.deltaRssBytes,
      })),
    }));
    displayGroups.push({
      id: c.id,
      label: c.displayLabel || c.shortLabel || c.label,
      isHarness: c.isHarness,
      isUnknownSubgroup: false,
      rssBytes: c.rssBytes,
      rssPercent: c.rssPercent,
      deltaRssBytes: c.deltaRssBytes,
      processCount: c.processCount,
      instanceCount: detailIndex.mem[c.id].length,
      instances: (c.instances || []).slice(0, 5).map((inst) => ({
        name: inst.childCount > 0 ? `${inst.name} (+${inst.childCount})` : inst.name,
        role: inst.role,
        roleLabel: inst.roleLabel,
        rssBytes: inst.rssBytes,
        deltaRssBytes: inst.deltaRssBytes,
        children: (inst.children || []).slice(0, 3).map((ch) => ({
          name: ch.name,
          role: ch.role,
          roleLabel: ch.roleLabel,
          rssBytes: ch.rssBytes,
          deltaRssBytes: ch.deltaRssBytes,
        })),
      })),
    });
  }
  for (const subBucket of Object.values(unknownSubgroupTotals)) {
    if (subBucket.rssBytes === null || subBucket.rssBytes <= 0) continue;
    detailIndex.mem[subBucket.id] = (subBucket.allInstances || []).map((inst) => ({
      itemId: inst.itemId || `unk-${subBucket.id}-${inst.pid}`,
      pid: inst.pid,
      name: inst.name,
      fullName: inst.fullName || inst.name,
      childCount: 0,
      role: inst.role,
      roleLabel: inst.roleLabel,
      rssBytes: inst.rssBytes,
      deltaRssBytes: inst.deltaRssBytes,
      children: [],
    }));
    displayGroups.push({
      id: subBucket.id,
      label: subBucket.shortLabel,
      isHarness: false,
      isUnknownSubgroup: true,
      rssBytes: subBucket.rssBytes,
      rssPercent: subBucket.rssPercent,
      deltaRssBytes: subBucket.deltaRssBytes,
      processCount: subBucket.processCount,
      instanceCount: detailIndex.mem[subBucket.id].length,
      instances: subBucket.instances,
    });
  }
  displayGroups.sort((a, b) => (b.rssBytes - a.rssBytes) || a.id.localeCompare(b.id));

  // Build separate CPU `cpuDisplayGroups` + complete worker-side `detailIndex.cpu`
  const cpuDisplayGroups = [];
  for (const catId of CATEGORY_ORDER) {
    if (catId === "unknown") continue;
    const c = categoryTotals[catId];
    if (!c || c.cpuNormPct === null || c.cpuNormPct <= 0) continue;
    detailIndex.cpu[c.id] = (c.allCpuInstances || []).map((inst) => ({
      itemId: inst.itemId || `inst-${inst.pid}`,
      pid: inst.pid,
      name: inst.childCount > 0 ? `${inst.name} (+${inst.childCount})` : inst.name,
      fullName: inst.fullName || inst.name,
      childCount: inst.childCount || 0,
      role: inst.role,
      roleLabel: inst.roleLabel,
      cpuNormPct: inst.cpuNormPct,
      deltaCpuNormPct: inst.deltaCpuNormPct,
      children: (inst.allCpuChildren || inst.cpuChildren || []).map((ch) => ({
        itemId: ch.itemId || `ch-${ch.pid}`,
        pid: ch.pid,
        name: ch.name,
        fullName: ch.fullName || ch.name,
        role: ch.role,
        roleLabel: ch.roleLabel,
        cpuNormPct: ch.cpuNormPct,
        deltaCpuNormPct: ch.deltaCpuNormPct,
      })),
    }));
    cpuDisplayGroups.push({
      id: c.id,
      label: c.displayLabel || c.shortLabel || c.label,
      isHarness: c.isHarness,
      isUnknownSubgroup: false,
      cpuNormPct: c.cpuNormPct,
      cpuSharePct: c.cpuSharePct,
      deltaCpuNormPct: c.deltaCpuNormPct,
      processCount: c.processCount,
      instanceCount: detailIndex.cpu[c.id].length,
      instances: (c.cpuInstances || []).slice(0, 5).map((inst) => ({
        name: inst.childCount > 0 ? `${inst.name} (+${inst.childCount})` : inst.name,
        role: inst.role,
        roleLabel: inst.roleLabel,
        cpuNormPct: inst.cpuNormPct,
        deltaCpuNormPct: inst.deltaCpuNormPct,
        children: (inst.cpuChildren || []).slice(0, 3).map((ch) => ({
          name: ch.name,
          role: ch.role,
          roleLabel: ch.roleLabel,
          cpuNormPct: ch.cpuNormPct,
          deltaCpuNormPct: ch.deltaCpuNormPct,
        })),
      })),
    });
  }
  for (const subBucket of Object.values(unknownSubgroupTotals)) {
    if (subBucket.cpuNormPct === null || subBucket.cpuNormPct <= 0) continue;
    detailIndex.cpu[subBucket.id] = (subBucket.allCpuInstances || []).map((inst) => ({
      itemId: inst.itemId || `unk-${subBucket.id}-${inst.pid}`,
      pid: inst.pid,
      name: inst.name,
      fullName: inst.fullName || inst.name,
      childCount: 0,
      role: inst.role,
      roleLabel: inst.roleLabel,
      cpuNormPct: inst.cpuNormPct,
      deltaCpuNormPct: inst.deltaCpuNormPct,
      children: [],
    }));
    cpuDisplayGroups.push({
      id: subBucket.id,
      label: subBucket.shortLabel,
      isHarness: false,
      isUnknownSubgroup: true,
      cpuNormPct: subBucket.cpuNormPct,
      cpuSharePct: subBucket.cpuSharePct,
      deltaCpuNormPct: subBucket.deltaCpuNormPct,
      processCount: subBucket.processCount,
      instanceCount: detailIndex.cpu[subBucket.id].length,
      instances: subBucket.cpuInstances,
    });
  }
  cpuDisplayGroups.sort((a, b) => (b.cpuNormPct - a.cpuNormPct) || a.id.localeCompare(b.id));

  const roundedTotalCpu =
    totalNormalizedCpuPercent !== null
      ? Number(Math.min(100, totalNormalizedCpuPercent).toFixed(2))
      : null;

  return {
    totalEstimatedRssBytes,
    totalDeltaRssBytes,
    totalNormalizedCpuPercent: roundedTotalCpu,
    rawTotalCpuPercent: hasAnyCpu ? Number(rawTotalCpuSum.toFixed(1)) : null,
    cpuClamped,
    logicalCpuCount,
    processCount: nodesByKey.size,
    missingRssProcessCount,
    categories: CATEGORY_ORDER.map((id) => categoryTotals[id]),
    categoryMap: categoryTotals,
    unknownSubgroups: Object.values(unknownSubgroupTotals),
    unknownSubgroupMap: unknownSubgroupTotals,
    displayGroups,
    cpuDisplayGroups,
    detailIndex,
    ucommTruncationStats,
    unknownBreakdown,
    unknownBreakdownOmittedCount,
    unknownBreakdownOmittedRssBytes,
    topByRss,
    topGrowers,
    topByCpu,
    tree,
    omittedRootCount: Math.max(0, displayRoots.length - tree.length),
    pidReuseEvents,
    nextProcessMap,
    nextPidToKey,
  };
}

export function buildAdaptiveRssBars(categories, categoryTrends = {}, maxRows = 8) {
  const coreSet = new Set([
    "codex",
    "claude_code",
    "dsh",
    "agy",
    "orca_runtime",
    "ade",
    "wechat_devtools",
    "browser",
    "unknown",
  ]);
  const active = (categories || [])
    .filter((c) => c && c.rssBytes !== null && c.rssBytes > 0)
    .sort((a, b) => (b.rssBytes - a.rssBytes) || a.id.localeCompare(b.id));

  if (active.length === 0) return [];
  const cap = Math.max(2, Math.floor(maxRows));

  const mapRow = (c) => ({
    id: c.id,
    label: c.shortLabel || c.label,
    rssBytes: c.rssBytes,
    deltaRssBytes: c.deltaRssBytes,
    processCount: c.processCount,
    isAggregated: false,
    includedLabels: [c.shortLabel || c.label],
    trend: Array.isArray(categoryTrends[c.id]) ? categoryTrends[c.id] : [],
  });

  if (active.length <= cap) {
    return active
      .map(mapRow)
      .sort((a, b) => (b.rssBytes - a.rssBytes) || a.id.localeCompare(b.id));
  }

  const corePresent = active.filter((c) => coreSet.has(c.id));
  const tailPresent = active.filter((c) => !coreSet.has(c.id));

  let kept = [];
  let overflow = [];

  if (corePresent.length < cap) {
    kept = [...corePresent];
    const remainingSlots = cap - kept.length;
    if (tailPresent.length <= remainingSlots) {
      kept.push(...tailPresent);
    } else {
      const individualTailSlots = Math.max(0, remainingSlots - 1);
      kept.push(...tailPresent.slice(0, individualTailSlots));
      overflow = tailPresent.slice(individualTailSlots);
    }
  } else {
    kept = [...corePresent];
    overflow = [...tailPresent];
  }

  const result = kept.map(mapRow);

  if (overflow.length === 1) {
    result.push(mapRow(overflow[0]));
  } else if (overflow.length > 1) {
    const aggRss = overflow.reduce((acc, c) => acc + (c.rssBytes || 0), 0);
    const aggProcs = overflow.reduce((acc, c) => acc + (c.processCount || 0), 0);
    const aggLabels = overflow.map((c) => c.shortLabel || c.label);
    const shortName = (lbl) => String(lbl || "").replace("构建/模拟", "构建");
    const compactNames =
      aggLabels.length === 2
        ? `${shortName(aggLabels[0])}/${shortName(aggLabels[1])}`
        : `${shortName(aggLabels[0])}+${aggLabels.length - 1}`;

    const maxTrendLen = overflow.reduce(
      (m, c) => Math.max(m, Array.isArray(categoryTrends[c.id]) ? categoryTrends[c.id].length : 0),
      0,
    );
    const aggTrend = [];
    for (let i = 0; i < maxTrendLen; i += 1) {
      let sum = 0;
      let hasAny = false;
      let gap = false;
      for (const c of overflow) {
        const pt = categoryTrends[c.id]?.[i];
        if (!pt) continue;
        if (pt.gap) gap = true;
        if (pt.rssBytes !== null && pt.rssBytes !== undefined) {
          sum += pt.rssBytes;
          hasAny = true;
        }
      }
      aggTrend.push({ rssBytes: hasAny ? sum : null, gap });
    }

    result.push({
      id: "other_aggregated",
      label: `其他(${compactNames})`,
      rssBytes: aggRss,
      deltaRssBytes: null,
      processCount: aggProcs,
      isAggregated: true,
      includedLabels: aggLabels,
      trend: aggTrend,
    });
  }

  result.sort((a, b) => (b.rssBytes - a.rssBytes) || a.id.localeCompare(b.id));
  return result;
}
