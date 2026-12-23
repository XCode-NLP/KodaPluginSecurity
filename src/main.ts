/**
 * Security check plugin: main part (QuickJS). Adapts `ctx` to the Host interface and
 * exposes UI methods and agent tools. How a check works is described in README.md.
 */
import { definePlugin, type Json, type PluginContext } from "@kodacode/desktop-plugin-sdk";
import { FixService } from "./main/fix";
import type { AgentEvent, Host } from "./main/host";
import { ScanService } from "./main/scanner";
import type { Mode } from "./shared/types";

const toJson = (value: unknown) => JSON.parse(JSON.stringify(value ?? null)) as Json;
const str = (value: unknown, name: string) => {
  if (typeof value !== "string" || !value) throw new Error(`${name} is required`);
  return value;
};

/** No silent fallback: a full check is the longest and most expensive one. */
const mode = (value: unknown): Mode => {
  if (value === "quick" || value === "standard" || value === "full") return value;
  throw new Error("mode must be quick, standard or full");
};

function hostFromContext(ctx: PluginContext): Host {
  // Older Koda builds have no ctx.chat.open: the plugin then works through the chat pane.
  const chat = ctx.chat as Omit<PluginContext["chat"], "open"> & { open?: PluginContext["chat"]["open"] };
  const openChat = typeof chat.open === "function" ? chat.open.bind(chat) : undefined;
  return {
    version: ctx.env.version,
    projects: () => ctx.projects.list(),
    listFiles: (projectPath, cursor, options) => ctx.projects.listFiles(projectPath, cursor, options),
    readText: (projectPath, path) => ctx.projects.readTextFile(projectPath, path),
    readFile: (projectPath, path) => ctx.projects.readFile(projectPath, path),
    fetch: (url, init) => ctx.http.fetch(url, init),
    agent: {
      open: (sessionId, projectPath, model) => ctx.agent.openSession({ sessionId, projectPath, model: model ?? null }),
      prompt: (request) =>
        ctx.agent.prompt({
          ...request,
          outputSchema: request.outputSchema as Record<string, Json> | undefined,
        }) as Promise<{ text: string; value: unknown }>,
      cancel: (sessionId) => ctx.agent.cancelSession(sessionId),
      reset: ctx.agent.resetSession ? (sessionId) => ctx.agent.resetSession!(sessionId) : undefined,
      close: (sessionId) => ctx.agent.closeSession(sessionId),
      models: (projectPath) => ctx.agent.listModels(projectPath),
      onEvent: (listener) => ctx.agent.onEvent((event) => listener(event as unknown as AgentEvent)),
    },
    chat: {
      open: openChat ? (options) => openChat(options) : undefined,
      insert: (text, sessionId) => ctx.chat.insertIntoComposer(text, sessionId),
      setContext: (sessionId, text) => ctx.chat.setContext(sessionId, text),
      session: (sessionId) => ctx.chat.getSession(sessionId),
    },
    storage: {
      get: <T>(key: string) => ctx.storage.get(key) as Promise<T | null>,
      set: (key, value) => ctx.storage.set(key, toJson(value)),
      delete: (key) => ctx.storage.delete(key),
    },
    post: (event, data) => ctx.ui.post(event, toJson(data)),
    notify: (title, body) => ctx.notifications.show({ title, body }),
    settings: async () => {
      const s = await ctx.settings.get();
      return {
        checkLibraries: s.checkLibraries !== false,
        aiWorkers: typeof s.aiWorkers === "number" ? s.aiWorkers : 4,
        draftModel: typeof s.draftModel === "string" ? s.draftModel.trim() : "",
      };
    },
    log: (level, ...args) => ctx.log[level](...args),
    now: () => Date.now(),
  };
}

export default definePlugin({
  async activate(ctx) {
    const host = hostFromContext(ctx);
    const scans = new ScanService(host);
    const fixes = new FixService(host, scans);
    await scans.recover();

    const handle = (method: string, fn: (p: Record<string, unknown>) => Promise<unknown>) =>
      ctx.ui.handle(method, async (params) => toJson(await fn((params ?? {}) as Record<string, unknown>)));

    handle("state", () => scans.state());
    handle("ai.available", (p) => scans.aiAvailable((p.projectPath as string) ?? null));
    handle("project.info", (p) => scans.projectInfo(str(p.projectPath, "projectPath")));
    handle("projects", () => scans.projectList());
    handle("scan.start", (p) =>
      scans.start(
        str(p.projectPath, "projectPath"),
        mode(p.mode),
        typeof p.model === "string" && p.model ? p.model : null,
      ),
    );
    handle("scan.cancel", (p) => scans.cancel(str(p.scanId, "scanId")));
    handle("scan.resume", (p) => scans.resume(str(p.scanId, "scanId")));
    handle("scan.get", (p) => scans.get(str(p.scanId, "scanId")));
    // scanId null opens the start screen («Новая проверка» in the sidebar).
    handle("ui.open", (p) => scans.requestOpen(typeof p.scanId === "string" && p.scanId ? p.scanId : null));
    handle("ui.current", (p) => scans.setCurrent(typeof p.scanId === "string" && p.scanId ? p.scanId : null));
    handle("history.list", (p) => scans.history((p.projectPath as string) || undefined));
    handle("history.delete", (p) => scans.remove(str(p.scanId, "scanId")));
    handle("finding.dismiss", (p) =>
      scans.dismiss(str(p.scanId, "scanId"), str(p.findingId, "findingId"), str(p.reason, "reason")),
    );
    handle("finding.restore", (p) => scans.restore(str(p.scanId, "scanId"), str(p.findingId, "findingId")));
    handle("fix.start", (p) =>
      fixes.start(
        str(p.scanId, "scanId"),
        Array.isArray(p.findingIds) ? (p.findingIds as string[]) : [str(p.findingId, "findingId")],
        (p.sessionId as string) || null,
      ),
    );
    handle("fix.next", (p) => fixes.next(str(p.sessionId, "sessionId"), str(p.findingId, "findingId")));
    handle("fix.state", (p) => fixes.state((p.sessionId as string) || null));
    handle("fix.manualStep", (p) =>
      fixes.manualStep(
        str(p.scanId, "scanId"),
        str(p.findingId, "findingId"),
        str(p.stepId, "stepId"),
        p.done === true,
      ),
    );

    ctx.tools.register("security_finding", async (args, call) => {
      const a = (args ?? {}) as { findingId?: string };
      const r = await fixes.findingTool(call.sessionId, a.findingId);
      return { content: r.content, structured: toJson(r.structured) };
    });
    ctx.tools.register("security_recheck", async (args, call) => {
      const a = (args ?? {}) as { findingId?: string };
      if (!a.findingId) return { content: "findingId is required", isError: true };
      const r = await fixes.recheckTool(call.sessionId, a.findingId);
      return { content: r.content, isError: r.isError, structured: toJson(r.structured) };
    });
  },
});
