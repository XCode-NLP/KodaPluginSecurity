import type { Scan } from "../shared/types";
import { newId } from "../shared/util";
import type { Host } from "./host";

export class SerialQueue {
  private tail = Promise.resolve();
  run<T>(task: () => Promise<T>): Promise<T> {
    const result = this.tail.then(task);
    this.tail = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }
}

interface PagedReport {
  parts: string[];
}
type StoredReport = Scan | PagedReport;

function parts(value: StoredReport | null): string[] {
  return value && "parts" in value ? value.parts : [];
}

/** The manifest is the commit point. The journal retires unused chunks even after a restart. */
export class ReportStore {
  private queue = new SerialQueue();
  constructor(private readonly storage: Host["storage"]) {}

  private async collect(key: string, kept: StoredReport | null) {
    const journal = await this.storage.get<string[]>(key + ":journal");
    if (!journal) return;
    const live = new Set(parts(kept));
    for (const part of journal) if (!live.has(part)) await this.storage.delete(part);
    await this.storage.delete(key + ":journal");
  }

  get(id: string) {
    return this.queue.run(async () => {
      const key = "scan:" + id;
      const stored = await this.storage.get<StoredReport>(key);
      await this.collect(key, stored);
      if (!stored) return null;
      let scan: Scan;
      if ("parts" in stored) {
        const chunks = [];
        for (const part of stored.parts) {
          const chunk = await this.storage.get<string>(part);
          if (typeof chunk !== "string") throw new Error("Не удалось прочитать часть отчёта");
          chunks.push(chunk);
        }
        scan = JSON.parse(chunks.join(""));
      } else scan = stored;
      // Older reports could include unrelated credentials on neighbouring source lines.
      let migrated = false;
      for (const finding of scan.findings) {
        if (finding.source !== "rule") continue;
        const safe = finding.secretHash ? "‹секрет скрыт›" : "";
        if (finding.evidence.excerpt !== safe) {
          finding.evidence.excerpt = safe;
          migrated = true;
        }
      }
      if (migrated) await this.replace(id, JSON.stringify(scan));
      return scan;
    });
  }

  set(scan: Scan) {
    const json = JSON.stringify(scan);
    return this.queue.run(() => this.replace(scan.id, json));
  }
  delete(id: string) {
    return this.queue.run(() => this.replace(id, null));
  }

  private async replace(id: string, json: string | null) {
    const key = "scan:" + id;
    const old = await this.storage.get<StoredReport>(key);
    await this.collect(key, old);
    const previous = parts(old);
    const chunks = new Map<string, string>();
    let next: StoredReport | null = null;
    if (json && json.length <= 960_000) next = JSON.parse(json);
    else if (json) {
      const generation = newId();
      const keys: string[] = [];
      for (let i = 0; i < json.length; i += 192_000) {
        const chunk = json.slice(i, i + 192_000);
        const prior = previous[keys.length];
        if (prior && (await this.storage.get<string>(prior)) === chunk) keys.push(prior);
        else {
          const name = key + ":" + generation + ":" + keys.length;
          chunks.set(name, chunk);
          keys.push(name);
        }
      }
      next = { parts: keys };
    }
    const garbage = [...previous, ...chunks.keys()];
    if (garbage.length) await this.storage.set(key + ":journal", garbage);
    let committed = false;
    try {
      for (const [part, chunk] of chunks) await this.storage.set(part, chunk);
      if (next) await this.storage.set(key, next);
      else await this.storage.delete(key);
      committed = true;
    } finally {
      if (garbage.length) await this.collect(key, committed ? next : old);
    }
  }
}
