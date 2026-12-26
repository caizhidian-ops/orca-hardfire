/**
 * Orca >=1.4.320 plugin entry point for orca-hardfire (internal id: mac-mem-watch, 0.1.2-rc.1).
 *
 * Exports:
 * - default function activate(orca)
 * - function deactivate()
 *
 * Uses Node built-in modules only; zero external dependencies.
 */

import { MemoryMonitorService } from "./lib/monitor-service.mjs";

let activeService = null;

export default async function activate(orca) {
  if (activeService) {
    await activeService.stop();
    activeService = null;
  }

  const service = new MemoryMonitorService(orca);
  activeService = service;
  await service.start();
  return service;
}

export async function deactivate() {
  if (!activeService) return;
  const service = activeService;
  activeService = null;
  await service.stop();
}
