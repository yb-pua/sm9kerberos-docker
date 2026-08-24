/** 设备适配器抽象：只产出最小化、非敏感的设备信息。 */

import type { PlatformType } from "./types.js";

export interface DeviceAdapter {
  /** 终端平台类型（用于服务端展示/策略，不参与安全判定）。 */
  platform(): PlatformType;
  /** 最小化设备标识：随机生成、本地持久化，不采集指纹类隐私字段。 */
  deviceId(): Promise<string>;
  /** 客户端能力声明（如 camera/file 可用性）。 */
  capabilities(): Record<string, boolean>;
}

function randomId(): string {
  const g = globalThis as { crypto?: { getRandomValues?: (a: Uint8Array) => Uint8Array } };
  if (g.crypto?.getRandomValues) {
    const b = new Uint8Array(16);
    g.crypto.getRandomValues(b);
    return Array.from(b).map((x) => x.toString(16).padStart(2, "0")).join("");
  }
  return "d-" + Math.random().toString(16).slice(2) + Date.now().toString(16);
}

function detectPlatform(): PlatformType {
  const g = globalThis as Record<string, unknown>;
  if (typeof g.window !== "undefined" && typeof g.document !== "undefined") {
    return "web";
  }
  if (typeof g.wx !== "undefined") return "miniprogram";
  if (typeof g.process !== "undefined") {
    const p = g.process as { versions?: Record<string, string>; env?: Record<string, string> };
    if (p.versions?.node) return p.env?.V9_PLATFORM === "cli" ? "cli" : "desktop";
  }
  if (typeof g.android !== "undefined") return "android";
  return "unknown";
}

/**
 * 默认实现：
 * - platform 由运行时特征推断；
 * - deviceId 首次生成后经 SessionStorage 持久化（仅本地，不上传额外字段）。
 */
export class DefaultDeviceAdapter implements DeviceAdapter {
  private cachedId = "";

  constructor(private readonly storage?: {
    get(): Promise<{ deviceId?: string } | undefined>;
    set(s: Record<string, unknown>): Promise<void>;
  }) {}

  platform(): PlatformType {
    return detectPlatform();
  }

  async deviceId(): Promise<string> {
    if (this.cachedId) return this.cachedId;
    const st = this.storage ? await this.storage.get() : undefined;
    this.cachedId = st?.deviceId || randomId();
    if (this.storage && !st?.deviceId) {
      await this.storage.set({ ...(st ?? {}), deviceId: this.cachedId });
    }
    return this.cachedId;
  }

  capabilities(): Record<string, boolean> {
    const g = globalThis as Record<string, unknown>;
    return {
      fetch: typeof g.fetch !== "undefined",
      camera: false,
      filePicker: typeof g.document !== "undefined" || typeof g.wx !== "undefined",
    };
  }
}
