/** 会话态存储抽象：终端差异由适配器处理，SDK 核心不依赖任何平台 API。 */

import type { StoredSessionState } from "./types.js";

export interface SessionStorage {
  get(): Promise<StoredSessionState | undefined>;
  set(state: StoredSessionState): Promise<void>;
  remove(): Promise<void>;
}

/** 内存实现（默认；每个 Client 实例独立，天然多会话隔离）。 */
export class MemorySessionStorage implements SessionStorage {
  private state?: StoredSessionState;

  async get(): Promise<StoredSessionState | undefined> {
    return this.state ? { ...this.state } : undefined;
  }

  async set(state: StoredSessionState): Promise<void> {
    this.state = { ...state };
  }

  async remove(): Promise<void> {
    this.state = undefined;
  }
}

/** 最小存储接口（Web localStorage / 小程序 storage 的共同子集）。 */
export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
  removeItem(key: string): void;
}

const KEY = "v9.session.state";

/**
 * WebStorage 适配器（浏览器 localStorage / 微信小程序 storage 均可实现
 * StorageLike）。只保存非敏感会话摘要与短期令牌；
 * 禁止把私钥、BioKey、key_hash、σ 等任何敏感材料放入。
 */
export class WebStorageSessionStorage implements SessionStorage {
  constructor(private readonly store: StorageLike) {}

  async get(): Promise<StoredSessionState | undefined> {
    const raw = this.store.getItem(KEY);
    if (!raw) return undefined;
    try {
      return JSON.parse(raw) as StoredSessionState;
    } catch {
      return undefined;
    }
  }

  async set(state: StoredSessionState): Promise<void> {
    this.store.setItem(KEY, JSON.stringify(state));
  }

  async remove(): Promise<void> {
    this.store.removeItem(KEY);
  }
}
