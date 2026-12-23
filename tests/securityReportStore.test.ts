import { describe, expect, it } from "vitest";
import { FixService } from "../src/main/fix";
import type { Host } from "../src/main/host";
import type { ScanService } from "../src/main/scanner";
import type { Finding } from "../src/shared/types";
import { ReportStore } from "../src/main/reportStore";
import type { Scan } from "../src/shared/types";

function fixture() {
  const values = new Map<string, unknown>();
  let fail = "";
  const storage = {
    async get<T>(key: string) {
      return structuredClone((values.get(key) as T) ?? null);
    },
    async set(key: string, value: unknown) {
      if (fail && key.endsWith(fail)) throw new Error("disk full");
      if (JSON.stringify(value).length > 1024 * 1024) throw new Error("value too large");
      values.set(key, structuredClone(value));
    },
    async delete(key: string) {
      values.delete(key);
    },
  };
  return {
    values,
    storage,
    store: new ReportStore(storage),
    failOn: (suffix: string) => {
      fail = suffix;
    },
  };
}

describe("security reports", () => {
  it("keeps the previous complete report on failed writes, recovers orphaned chunks, and removes all parts", async () => {
    const { values, storage, store, failOn } = fixture();
    const scan = { id: "large", findings: [], rejected: [{ reason: "а".repeat(1_200_000) }] } as unknown as Scan;
    await store.set(scan);
    expect(await new ReportStore(storage).get(scan.id)).toEqual(scan);
    const original = new Map(values);
    failOn(":1");
    const updated = { ...scan, rejected: [{ category: "other", file: "a", reason: "б".repeat(1_400_000) }] };
    await expect(store.set(updated)).rejects.toThrow("disk full");
    expect(values).toEqual(original);
    failOn("");
    values.set("scan:large:journal", ["scan:large:orphan"]);
    values.set("scan:large:orphan", "obsolete");
    expect(await new ReportStore(storage).get(scan.id)).toEqual(scan);
    expect(values).toEqual(original);
    await store.set(updated);
    expect(await store.get(scan.id)).toEqual(updated);
    await store.delete(scan.id);
    expect(values.size).toBe(0);
  });

  it("removes old source excerpts from stored reports when loading them", async () => {
    const { values, store } = fixture();
    values.set("scan:old", { id: "old", findings: [{ source: "rule", evidence: { excerpt: "old source text" } }] });
    expect((await store.get("old"))?.findings[0].evidence.excerpt).toBe("");
    expect(JSON.stringify(values.get("scan:old"))).not.toContain("old source text");
  });
});

describe("AI finding recheck", () => {
  it("uses a separate session per check and closes both failed and successful prompts", async () => {
    const opened: string[] = [],
      closed: string[] = [];
    let calls = 0;
    const host = {
      agent: {
        open: async (id: string) => {
          opened.push(id);
        },
        close: async (id: string) => {
          closed.push(id);
        },
        prompt: async () => {
          if (calls++ === 0) throw new Error("offline");
          return { value: { fixed: false, reason: "pending" } };
        },
      },
    } as unknown as Host;
    const service = new FixService(host, {} as ScanService);
    const finding = {
      id: "f",
      source: "ai",
      category: "other",
      locations: [],
      evidence: { excerpt: "", trace: [] },
      human: { title: "title", manualSteps: [] },
      dev: { summary: "test", references: [] },
    } as unknown as Finding;
    const scan = { projectPath: "/p", modelId: null } as Scan;
    const both = await Promise.allSettled([service.recheck(scan, finding), service.recheck(scan, finding)]);
    expect(both.map((r) => r.status)).toEqual(["rejected", "fulfilled"]);
    expect(new Set(opened).size).toBe(2);
    expect(closed.sort()).toEqual(opened.sort());
  });
});
