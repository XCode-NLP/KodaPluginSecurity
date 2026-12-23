/**
 * Scan pipeline: snapshot → profile →
 * secrets ∥ libraries and configs → AI audit (standard and full modes) → verification and report.
 * Everything long runs here, in the background; the UI gets events through host.post.
 */
import { ReportStore, SerialQueue } from "./reportStore";
import { LOCKFILE_NAMES, parseLockfile, siblingManifest, uniqueDependencies } from "../shared/lockfiles";
import { OSV_BATCH, OSV_CHUNK, OSV_VULN, compactVuln, dependencyFinding, fixedVersion, osvQuery, type VulnInfo } from "../shared/osv";
import {
  AREA_BYTES,
  estimateFullCheck,
  focusAreas,
  isAuditCode,
  keyFiles,
  planAreas,
  riskScore,
  splitArea,
  type Sizes,
} from "../shared/areas";
import { MANIFEST_NAMES, detectProfile } from "../shared/profile";
import {
  AUDIT_SCHEMA,
  FINISH_ON_BUDGET,
  FINISH_ON_LOOP,
  FINISH_ON_STALL,
  MAP_SCHEMA,
  GROUP_SCHEMA,
  TEXTS_SCHEMA,
  VERIFY_SCHEMA,
  aiFinding,
  auditPrompt,
  fileTree,
  mapPrompt,
  techView,
  groupPrompt,
  normalizeCandidate,
  normalizeVerdict,
  notCriticalReason,
  textsPrompt,
  uniqueTrace,
  verifyPrompt,
  type AreaCode,
  type Candidate,
  type CandidateCode,
  type MapArea,
  type ProjectMap,
  type Verdict,
} from "../shared/prompts";
import { applyDismissed, compareFindings, countFindings, dedupe, keepsCritical, severityFor } from "../shared/report";
import {
  hiddenCandidates,
  scanFile,
  scanFrameHeaders,
  scanSupabaseMigrations,
  type Hint,
  type RuleContext,
} from "../shared/rules";
import { CATEGORY_TITLES, PASSED, hasJargon, plainTitle, plural, sentence, withoutProcessTalk } from "../shared/texts";
import { codeAround, importsOf, outlineOf, packagesOf, signaturesOf } from "../shared/related";
import type {
  CheckLine,
  Finding,
  HistoryItem,
  Mode,
  Profile,
  Scan,
  SourceFile,
  Stage,
  StageId,
  TaskStat,
} from "../shared/types";
import { basename, dirname, fnv1a, gitignoreMatcher, join, newId, sleep, yieldNow } from "../shared/util";
import type { AgentEvent, Host } from "./host";

export const TILE_COUNT = 196;
/**
 * An agent prompt has no overall time or tool limit; it stops when the agent goes quiet this long.
 * A slow model writes its whole answer (a tool call) without a single event, and on a real check
 * of a big project that took over 3 minutes: a shorter wait threw away finished work. A turn that
 * hangs after the answer is handed in is ended by Koda itself.
 */
const IDLE_MS = 5 * 60_000;
/** A scan left running and saved this recently goes on by itself after a restart, this many times. */
const AUTO_RESUME_MS = 15 * 60_000;
const AUTO_RESUMES = 3;
/**
 * A task that failed on the model service or the agent process waits this long before each new try.
 * A short outage of the model service failed half the areas of a full check at once; tries spaced
 * by minutes outlast it.
 */
const RETRY_DELAYS_MS = [30_000, 120_000];
/** Candidates of one file checked by one verifier at once. */
const VERIFY_BATCH = 4;
/** Files outside an area whose declarations come with its code, and their lines in all. */
const RELATED_FILES = 12;
const RELATED_LINES = 150;
const MAX_TASK_STATS = 400;
/** Files the cartographer may open itself, on top of the key files it gets inline. */
const MAP_READS = 10;
/** AI agents at once: the setting picks 1–6 (the host allows 8 sessions, the fix flow needs some). */
const MAX_WORKERS = 6;
const DEFAULT_WORKERS = 4;
const workersOf = (settings: { aiWorkers?: number }) =>
  Math.max(1, Math.min(MAX_WORKERS, settings.aiWorkers || DEFAULT_WORKERS));
/**
 * A file up to this size goes to the verifier whole. A bigger one goes as the lines around each
 * place, the rest of it as its declarations: places at the start and the end of a big file used to
 * bring everything between them, and every turn of the agent sends the prompt again.
 */
const VERIFY_WHOLE_BYTES = 32_000;
const VERIFY_LINES = { before: 40, after: 100 };
/** The same search this many times in one task means the agent goes in circles. */
const LOOP_REPEATS = 5;
/** Reads of one file whose part the host did not report count higher: they may be different parts. */
const READ_REPEATS = 8;
/**
 * Tool calls per task. Every turn sends the whole conversation again, so an agent that wanders
 * costs far more than its answer: an audit gets its code inline and a verifier gets the file.
 * Over the budget the agent answers from what it has read (FINISH_ON_BUDGET).
 */
const AUDIT_TOOLS = 20;
const VERIFY_TOOLS = 10;
/** Files that import a package, kept per package to verify a vulnerable library. */
const IMPORTERS_PER_PACKAGE = 5;
const MAX_HISTORY = 20;
const READ_CONCURRENCY = 16;
/** readTextFile reads up to 2 MB with a hash; readFile up to 5 MB; larger files cannot be read by a plugin. */
const TEXT_LIMIT = 2 * 1024 * 1024;
const FILE_LIMIT = 5 * 1024 * 1024;
export async function readSource(
  host: Host,
  project: string,
  path: string,
  size: number,
  inGit: boolean,
): Promise<SourceFile | null> {
  if (size > FILE_LIMIT) throw new Error("Файл больше 5 МБ");
  if (size > TEXT_LIMIT) {
    const text = await host.readFile(project, path);
    if (text.includes("\0")) throw new Error("the file looks binary");
    return { path, text, hash: null, inGit };
  }
  const r = await host.readText(project, path);
  return r.hash === null ? null : { path, text: r.text, hash: r.hash, inGit };
}

export async function ignoreCheck(host: Host, project: string, sizes: Map<string, number>, gitFiltered: boolean) {
  if (gitFiltered) return (path: string) => !sizes.has(path);
  const dirs = new Set([""]);
  for (const path of sizes.keys()) if (basename(path) === ".gitignore") dirs.add(dirname(path));
  const rules: Array<{ dir: string; matches: (path: string) => boolean }> = [];
  for (const dir of dirs) {
    const { text } = await host.readText(project, join(dir, ".gitignore"));
    if (text) rules.push({ dir, matches: gitignoreMatcher(text) });
  }
  return (path: string) =>
    rules.some(
      ({ dir, matches }) => (!dir || path.startsWith(dir + "/")) && matches(dir ? path.slice(dir.length + 1) : path),
    );
}

/** Hints only steer the auditors (60 per area). */
const MAX_HINTS = 5000;

const WEIGHTS: Record<StageId, number> = { snapshot: 5, profile: 5, secrets: 20, deps_config: 15, ai: 45, report: 10 };
export const STEPS: Array<{ id: string; label: string; stages: StageId[] }> = [
  { id: "profile", label: "Смотрим, из чего состоит проект", stages: ["snapshot", "profile"] },
  { id: "secrets", label: "Ищем ключи и пароли в коде", stages: ["secrets"] },
  { id: "deps", label: "Проверяем библиотеки и настройки", stages: ["deps_config"] },
  { id: "ai", label: "Агенты ищут уязвимости", stages: ["ai"] },
  { id: "report", label: "Собираем отчёт", stages: ["report"] },
];

export const projectKey = (projectPath: string) => fnv1a(projectPath);
const historyKey = (p: string) => `history:${projectKey(p)}`;
const dismissedKey = (p: string) => `dismissed:${projectKey(p)}`;

export interface AgentNow {
  role: string;
  task: string;
  action: string;
  kind: "read" | "search" | "think" | "write" | "other";
}
export interface FeedItem {
  role: string;
  text: string;
  kind: AgentNow["kind"];
  at: number;
  /** The text names a concrete file or query, not just «Читает файл». */
  specific?: boolean;
}
const FEED_SIZE = 40;

class Cancelled extends Error {
  constructor() {
    super("cancelled");
  }
}

/** The loop guard stopped an agent that kept repeating the same reads or searches. */
class Looped extends Error {
  constructor() {
    super("agent went in circles");
  }
}

interface Run {
  scan: Scan;
  cancelled: boolean;
  /** Tool calls of the current task per session, to catch an agent going in circles. */
  repeats: Map<string, { counts: Map<string, number>; counted: Set<string> }>;
  looping: Set<string>;
  paths: string[];
  hashes: Map<string, string | null>;
  sizes: Map<string, number>;
  /** Files: «w» waits, «s» is being read, «d» done. Found problems are drawn over it from the findings. */
  tiles: string[];
  tileOf: Map<string, number>;
  /**
   * Critical findings a verifier has yet to look at: a second look at an AI one, the use check of a
   * library. Not shown until it is done, so the counter and the red tile never take one back.
   */
  awaiting: Set<Finding>;
  /** Rule findings of the files read so far, before they join the scan at the end of reading. */
  early: Finding[];
  pulse: Map<number, number>;
  hints: Hint[];
  clientTables: Set<string>;
  checked: Set<string>;
  envServerSecret: boolean;
  migrations: SourceFile[];
  headerConfigs: SourceFile[];
  manifests: Record<string, string>;
  isIgnored: (path: string) => boolean;
  sessions: Set<string>;
  /** Sessions that already ran a task: the next task gets a new process with an empty context. */
  usedSessions: Set<string>;
  /** What each AI session works on now, for «Что сейчас делает ИИ». */
  agents: Map<string, AgentNow>;
  /** Recent agent actions in plain words, newest last. */
  feed: FeedItem[];
  seenActivities: Set<string>;
  /** Feed entries by activity, so a later update (with the file path) rewrites its entry. */
  feedIndex: Map<string, FeedItem>;
  /** One slot per AI session, known from the settings at the start: the block keeps its height. */
  laneIds: string[];
  laneCount: number;
  /** The file of each read in progress, by session and call. */
  callPaths: Map<string, string>;
  /** Code files an auditor got inline and finished its area with. */
  auditRead: Set<string>;
  taskReads: Map<string, Set<string>>;
  /** Stage of the AI step, so free agent slots can say why they wait. */
  aiPhase: "waiting" | "map" | "audit" | "texts";
  /** The task each AI session works on now, with its cost so far. */
  stats: Map<string, TaskStat>;
  /** Declarations of files around audit areas, read once per check. */
  signatures: Map<string, string[]>;
  /** Code files that import each npm package, from the secrets pass. */
  importers: Map<string, string[]>;
  lastPost: number;
  postTimer: boolean;
}

/** Vulnerability descriptions kept between checks, and the key of their last-use index. */
const OSV_CACHE_LIMIT = 400;
const OSV_CACHE_INDEX = "osvCacheIndex";

export class ScanService {
  private runs = new Map<string, Run>();
  private readonly transitions = new SerialQueue();
  private readonly historyWrites = new SerialQueue();
  /** Changes of saved reports (dismiss, fix status, manual steps), one at a time. */
  private readonly edits = new SerialQueue();
  private readonly osvCache = new SerialQueue();
  private readonly reports: ReportStore;
  private unsaved: Scan | null = null;
  private agentOk: boolean | null = null;
  /** The model list can take seconds to fetch: answer from memory for a minute. */
  private modelsCache = new Map<
    string,
    { at: number; value: { currentModelId: string; models: Array<{ modelId: string; name: string }> } }
  >();
  /** A report another page asked to open; the workspace picks it up on load. */
  private pendingOpen: string | null = null;
  /** The report the workspace shows now, for the sidebar's selected row. */
  private currentScan: string | null = null;

  constructor(private readonly host: Host) {
    this.reports = new ReportStore(host.storage);
    host.agent.onEvent((event) => this.onAgentEvent(event));
  }

  // ---------- public API used by ui.handle ----------

  async state(): Promise<unknown> {
    const projects = await this.host.projects();
    const prefs =
      (await this.host.storage.get<{ mode?: Mode; projectPath?: string; model?: string | null }>("prefs")) ?? {};
    const running = this.runs.keys().next().value ?? null;
    const open = this.pendingOpen;
    this.pendingOpen = null;
    return {
      open,
      current: this.currentScan,
      projects,
      projectPath:
        prefs.projectPath && projects.some((p) => p.path === prefs.projectPath)
          ? prefs.projectPath
          : (projects[0]?.path ?? null),
      mode: prefs.mode ?? "standard",
      model: prefs.model ?? null,
      running,
      steps: STEPS.map((s) => ({ id: s.id, label: s.label })),
    };
  }

  /** The workspace reports which scan it shows (null on the start screen). */
  async setCurrent(scanId: string | null): Promise<null> {
    if (this.currentScan === scanId) return null;
    this.currentScan = scanId;
    await this.host.post("ui.current", { scanId });
    return null;
  }

  /** Sidebar and chat pane open a report in the workspace. */
  async requestOpen(scanId: string | null): Promise<null> {
    this.pendingOpen = scanId;
    await this.host.post("ui.open", { scanId });
    return null;
  }

  /** Whether the read-only agent is usable (Full mode). */
  async aiAvailable(projectPath: string | null): Promise<{
    ok: boolean;
    reason?: string;
    currentModelId?: string;
    models?: Array<{ modelId: string; name: string }>;
  }> {
    try {
      const key = projectPath ?? "";
      const cached = this.modelsCache.get(key);
      const list =
        cached && this.host.now() - cached.at < 60_000 ? cached.value : await this.host.agent.models(projectPath);
      this.modelsCache.set(key, { at: cached && list === cached.value ? cached.at : this.host.now(), value: list });
      this.agentOk = true;
      return { ok: true, currentModelId: list.currentModelId, models: list.models };
    } catch (error) {
      this.agentOk = false;
      return {
        ok: false,
        reason: /auth|login|sign/i.test(String(error))
          ? "Нужен вход в аккаунт Koda"
          : "Не получилось подключиться к ИИ",
      };
    }
  }

  /** Quick profile for the project pill and the last scan of that project. */
  async projectInfo(projectPath: string): Promise<unknown> {
    const page = await this.host.listFiles(projectPath);
    const manifests: Record<string, string> = {};
    for (const f of page.files.filter((f) => MANIFEST_NAMES.includes(basename(f.path))).slice(0, 20)) {
      manifests[f.path] = (await this.host.readText(projectPath, f.path).catch(() => ({ text: "" }))).text;
    }
    const name = projectPath.split("/").filter(Boolean).pop() ?? projectPath;
    const profile = detectProfile(
      name,
      page.files.map((f) => f.path),
      manifests,
    );
    const history = await this.history(projectPath);
    const estimate = await this.estimate(projectPath).catch(() => null);
    // Nothing to check yet: a project just created in chat, before the agent wrote any file.
    const empty = page.files.length === 0 && (estimate ? estimate.files === 0 : true);
    return { profile, last: history[0] ?? null, estimate, empty };
  }

  /** Projects for the picker, each with its latest check (a running one first). */
  async projectList(): Promise<Array<{ path: string; name: string; last: HistoryItem | null }>> {
    const running = new Map([...this.runs.values()].map((r) => [r.scan.projectPath, this.historyItem(r.scan)]));
    return Promise.all(
      (await this.host.projects()).map(async (p) => ({
        path: p.path,
        name: p.name,
        last: running.get(p.path) ?? (await this.history(p.path))[0] ?? null,
      })),
    );
  }

  /** How big the full check will be, from the whole file list; cached per project for a minute. */
  private estimates = new Map<
    string,
    { at: number; value: ReturnType<typeof estimateFullCheck> & { files: number } }
  >();
  private async estimate(projectPath: string) {
    const cached = this.estimates.get(projectPath);
    if (cached && this.host.now() - cached.at < 60_000) return cached.value;
    const paths: string[] = [];
    const sizes = new Map<string, number>();
    let cursor: string | undefined;
    for (;;) {
      const page = await this.host.listFiles(projectPath, cursor, { all: true });
      for (const f of page.files) {
        paths.push(f.path);
        sizes.set(f.path, f.size);
      }
      if (!page.nextCursor) break;
      cursor = page.nextCursor;
    }
    const settings = await this.host.settings();
    const value = { ...estimateFullCheck(paths, workersOf(settings), sizes), files: paths.length };
    this.estimates.set(projectPath, { at: this.host.now(), value });
    return value;
  }

  /** `model` null: the project's default model in Koda. */
  async start(projectPath: string, mode: Mode, model: string | null = null): Promise<{ scanId: string }> {
    return this.transitions.run(() => this.startOne(projectPath, mode, model));
  }

  private async startOne(projectPath: string, mode: Mode, model: string | null) {
    for (const run of this.runs.values()) {
      if (
        !run.cancelled &&
        run.scan.projectPath === projectPath &&
        run.scan.mode === mode &&
        (!model || run.scan.modelId === model)
      )
        return { scanId: run.scan.id };
      throw new Error("Дождитесь завершения текущей проверки");
    }
    const projects = await this.host.projects();
    const project = projects.find((p) => p.path === projectPath);
    if (!project) throw new Error("Проект не открыт в Koda");
    await this.host.storage.set("prefs", { mode, projectPath, model });
    const scan: Scan = {
      id: newId("s"),
      projectPath,
      projectName: project.name,
      mode,
      status: "running",
      startedAt: this.host.now(),
      finishedAt: null,
      pluginVersion: this.host.version,
      modelId: model,
      stages: (Object.keys(WEIGHTS) as StageId[]).map((id) => ({
        id,
        status: mode === "quick" && id === "ai" ? "skipped" : "wait",
      })),
      profile: null,
      coverage: { filesListed: 0, filesScanned: 0, truncated: false, skipped: [] },
      counts: { critical: 0, minor: 0, passed: 0, dismissed: 0 },
      findings: [],
      passed: [],
      notChecked: [],
      rejected: [],
      usage: { promptTokens: 0, agentPrompts: 0 },
      percent: 0,
    };
    this.launch(scan);
    return { scanId: scan.id };
  }

  async resume(scanId: string): Promise<{ scanId: string }> {
    return this.transitions.run(() => this.resumeOne(scanId));
  }

  private async resumeOne(scanId: string) {
    for (const run of this.runs.values()) {
      if (!run.cancelled && run.scan.id === scanId) return { scanId };
      throw new Error("Дождитесь завершения текущей проверки");
    }
    const scan = await this.reports.get(scanId);
    if (!scan) throw new Error("Проверка не найдена");
    for (const s of scan.stages) if (s.status === "running" || s.status === "failed") s.status = "wait";
    // A finished check with areas the AI did not get to: only those areas run again, on the saved map.
    const missed = scan.notChecked.filter((c) => c.id.startsWith("area:"));
    if (scan.mode !== "quick" && missed.length && scan.aiState?.map) {
      for (const s of scan.stages) if (s.id === "ai") s.status = "wait";
      scan.notChecked = scan.notChecked.filter(
        (c) => !c.id.startsWith("area:") && !["ai-coverage", "map", "verify", "stage:ai"].includes(c.id),
      );
    }
    scan.status = "running";
    scan.finishedAt = null;
    this.launch(scan);
    return { scanId };
  }

  async cancel(scanId: string): Promise<null> {
    const run = this.runs.get(scanId);
    if (!run) return null;
    run.cancelled = true;
    for (const s of run.sessions) await this.host.agent.cancel(s).catch(() => undefined);
    return null;
  }

  async get(scanId: string): Promise<Scan | null> {
    return this.runs.get(scanId)?.scan ?? (this.unsaved?.id === scanId ? this.unsaved : await this.reports.get(scanId));
  }

  async history(projectPath?: string): Promise<HistoryItem[]> {
    if (projectPath) return (await this.host.storage.get<HistoryItem[]>(historyKey(projectPath))) ?? [];
    const out: HistoryItem[] = [];
    for (const p of await this.host.projects())
      out.push(...((await this.host.storage.get<HistoryItem[]>(historyKey(p.path))) ?? []));
    const running = [...this.runs.values()].map((r) => this.historyItem(r.scan));
    // Entries written before startedAt existed: an interrupted scan has no end time either.
    for (const h of out)
      if (h.startedAt === undefined && h.finishedAt === null)
        h.startedAt = (await this.reports.get(h.scanId))?.startedAt;
    // Running first, then newest by end time (or start time for a scan that never ended).
    const when = (h: HistoryItem) => h.finishedAt ?? h.startedAt ?? 0;
    return [...running, ...out.filter((h) => !this.runs.has(h.scanId)).sort((a, b) => when(b) - when(a))];
  }

  async dismiss(scanId: string, findingId: string, reason: string): Promise<Scan["counts"]> {
    const { scan } = await this.edit(scanId, async (scan) => {
      const f = findingOf(scan, findingId);
      const map =
        (await this.host.storage.get<Record<string, { reason: string; at: number; title: string }>>(
          dismissedKey(scan.projectPath),
        )) ?? {};
      map[f.fingerprint] = { reason, at: this.host.now(), title: f.human.title };
      const keys = Object.keys(map);
      if (keys.length > 1000) delete map[keys[0]];
      await this.host.storage.set(dismissedKey(scan.projectPath), map);
      f.status = "dismissed";
      f.dismissed = { reason, at: this.host.now() };
    });
    return scan.counts;
  }

  async restore(scanId: string, findingId: string): Promise<Scan["counts"]> {
    const { scan } = await this.edit(scanId, async (scan) => {
      const f = findingOf(scan, findingId);
      const map = (await this.host.storage.get<Record<string, unknown>>(dismissedKey(scan.projectPath))) ?? {};
      delete map[f.fingerprint];
      await this.host.storage.set(dismissedKey(scan.projectPath), map);
      f.status = "open";
      delete f.dismissed;
    });
    return scan.counts;
  }

  /** Removes a finished or stopped scan with its report; a running one must be stopped first. */
  async remove(scanId: string): Promise<null> {
    return this.transitions.run(() => this.historyWrites.run(() => this.removeOne(scanId)));
  }

  private async removeOne(scanId: string): Promise<null> {
    if (this.runs.has(scanId)) throw new Error("Сначала остановите проверку");
    const stored = await this.reports.get(scanId);
    const paths = stored ? [stored.projectPath] : (await this.host.projects()).map((p) => p.path);
    for (const path of paths) {
      const key = historyKey(path);
      const list = (await this.host.storage.get<HistoryItem[]>(key)) ?? [];
      const rest = list.filter((h) => h.scanId !== scanId);
      if (rest.length !== list.length) await this.host.storage.set(key, rest);
    }
    await this.reports.delete(scanId);
    if ((await this.host.storage.get<{ scanId: string }>("active"))?.scanId === scanId)
      await this.host.storage.delete("active");
    if (this.unsaved?.id === scanId) this.unsaved = null;
    if (this.pendingOpen === scanId) this.pendingOpen = null;
    if (this.currentScan === scanId) this.currentScan = null;
    await this.host.post("scan.deleted", { scanId });
    await this.host.post("history.changed");
    return null;
  }

  /**
   * After a crash or restart a scan left as running becomes interrupted. One saved a few minutes ago
   * was stopped by a reload of the plugin or of Koda, not by the owner: it goes on by itself, a few
   * times at most, so a scan that keeps breaking something does not start over and over.
   */
  recover(): Promise<void> {
    return this.transitions.run(() => this.recoverOne());
  }

  private async recoverOne(): Promise<void> {
    const active = await this.host.storage.get<{ scanId: string }>("active");
    if (!active || this.runs.has(active.scanId)) return;
    const scan = await this.reports.get(active.scanId);
    const fresh = !!scan?.savedAt && this.host.now() - scan.savedAt < AUTO_RESUME_MS;
    if (scan && scan.status === "running" && fresh && (scan.autoResumes ?? 0) < AUTO_RESUMES) {
      scan.autoResumes = (scan.autoResumes ?? 0) + 1;
      this.host.log("info", "scan resumed after a restart", scan.id);
      await this.save(scan);
      await this.resumeOne(scan.id);
      return;
    }
    if (scan && scan.status === "running") {
      scan.status = "interrupted";
      await this.save(scan);
      await this.addHistory(scan);
    }
    await this.host.storage.delete("active");
  }

  /**
   * Changes a report and saves it. Every change starts from the latest saved copy and they run one
   * at a time: a recheck that took a minute used to write back the report as it was before it began,
   * dropping what the owner had dismissed or ticked meanwhile. `change` must not wait on agents.
   */
  edit<T>(scanId: string, change: (scan: Scan) => T | Promise<T>): Promise<{ scan: Scan; value: T }> {
    return this.edits.run(async () => {
      const scan = await this.mustGet(scanId);
      const value = await change(scan);
      scan.counts = countFindings(scan.findings, scan.passed.length);
      await this.save(scan);
      await this.addHistory(scan);
      await this.host.post("history.changed");
      return { scan, value };
    });
  }

  async latestForProject(projectPath: string): Promise<Scan | null> {
    for (const h of await this.history(projectPath)) {
      const scan = await this.get(h.scanId);
      if (scan && scan.status !== "running") return scan;
    }
    return null;
  }

  // ---------- pipeline ----------

  private launch(scan: Scan): void {
    const run: Run = {
      scan,
      cancelled: false,
      repeats: new Map(),
      looping: new Set(),
      paths: [],
      hashes: new Map(),
      sizes: new Map(),
      tiles: [],
      tileOf: new Map(),
      awaiting: new Set(),
      early: [],
      pulse: new Map(),
      hints: [],
      clientTables: new Set(),
      checked: new Set(),
      envServerSecret: false,
      migrations: [],
      headerConfigs: [],
      manifests: {},
      isIgnored: () => false,
      sessions: new Set(),
      usedSessions: new Set(),
      agents: new Map(),
      feed: [],
      seenActivities: new Set(),
      feedIndex: new Map(),
      laneIds: [],
      laneCount: DEFAULT_WORKERS,
      callPaths: new Map(),
      auditRead: new Set(scan.auditedPaths ?? []),
      taskReads: new Map(),
      stats: new Map(),
      signatures: new Map(),
      importers: new Map(),
      aiPhase: "waiting",
      lastPost: 0,
      postTimer: false,
    };
    this.runs.set(scan.id, run);
    void this.execute(run).catch((error) => this.host.log("error", "scan completion failed", String(error)));
  }

  private async execute(run: Run): Promise<void> {
    const { scan } = run;
    try {
      const settings = await this.host.settings().catch(() => ({ aiWorkers: DEFAULT_WORKERS, checkLibraries: true }));
      run.laneCount = workersOf(settings);
      await this.host.storage.set("active", { scanId: scan.id });
      await this.save(scan);
      await this.host.post("history.changed");
      // Snapshot and profile are cheap and needed by every later stage, so a resume redoes them.
      await this.stage(run, "snapshot", () => this.snapshot(run), true);
      await this.stage(run, "profile", () => this.profile(run), true);
      const parallel = await Promise.allSettled([
        this.stage(run, "secrets", () => this.secrets(run)),
        this.stage(run, "deps_config", () => this.depsAndConfig(run)),
      ]);
      for (const result of parallel) if (result.status === "rejected") throw result.reason;
      if (scan.mode !== "quick") await this.stage(run, "ai", () => this.ai(run));
      await this.stage(run, "report", () => this.report(run), true);
      const partial =
        scan.stages.some((s) => s.status === "failed") ||
        scan.coverage.truncated ||
        scan.coverage.skipped.length > 0 ||
        scan.notChecked.some((line) => /^(osv-|area:|lock:|too-large|ai-coverage)/.test(line.id));
      scan.status = run.cancelled ? "cancelled" : partial ? "partial" : "done";
    } catch (error) {
      if (error instanceof Cancelled || run.cancelled) {
        scan.status = "cancelled";
        await this.report(run).catch(() => undefined);
      } else {
        this.host.log("error", "scan failed", String(error));
        scan.status = "failed";
        scan.notChecked.push({ id: "failed", text: "Не удалось завершить проверку", reason: humanError(error) });
      }
    } finally {
      scan.finishedAt = this.host.now();
      scan.percent = 100;
      for (const s of run.sessions) await this.host.agent.close(s).catch(() => undefined);
      try {
        try {
          await this.save(scan);
        } catch (error) {
          scan.status = "failed";
          scan.notChecked.push({ id: "storage", text: "Не удалось сохранить отчёт", reason: humanError(error) });
          this.unsaved = scan;
          // Even when the report exceeds the total quota, persist a small, terminal record.
          const failure: Scan = {
            ...scan,
            findings: [],
            passed: [],
            rejected: [],
            aiState: undefined,
            auditedPaths: undefined,
            doneAreas: [],
            counts: countFindings([], 0),
            coverage: { ...scan.coverage, skipped: [] },
            usage: { promptTokens: scan.usage.promptTokens, agentPrompts: scan.usage.agentPrompts },
            notChecked: scan.notChecked.slice(-1),
          };
          await this.reports.set(failure).catch((e) => this.host.log("error", "failed to save scan status", String(e)));
        }
        await this.addHistory(scan).catch((e) => this.host.log("error", "failed to save history", String(e)));
        await this.host.storage.delete("active");
      } finally {
        this.runs.delete(scan.id);
        this.fractions.delete(scan.id);
        await this.host.post("scan.finished", { scanId: scan.id, status: scan.status, counts: scan.counts });
        await this.host.post("history.changed");
      }
      if (scan.status === "done" || scan.status === "partial")
        await this.host
          .notify(
            `Проверка ${scan.projectName} завершена`,
            scan.counts.critical
              ? `Нашли критичных проблем: ${scan.counts.critical}. Их стоит исправить до публикации.`
              : scan.counts.minor
                ? `Критичных проблем нет. Некритичных: ${scan.counts.minor}.`
                : scan.status === "partial"
                  ? "Проверка завершена частично."
                  : "Проблем не нашли.",
          )
          .catch(() => undefined);
    }
  }

  private async stage(run: Run, id: StageId, body: () => Promise<void>, always = false): Promise<void> {
    const stage = run.scan.stages.find((s) => s.id === id)!;
    if (stage.status === "skipped" || (stage.status === "done" && !always)) return;
    this.check(run);
    stage.status = "running";
    stage.startedAt = this.host.now();
    this.progress(run);
    try {
      await body();
      stage.status = "done";
    } catch (error) {
      if (error instanceof Cancelled || run.cancelled) throw new Cancelled();
      stage.status = "failed";
      stage.reason = humanError(error);
      this.host.log("warn", `stage ${id} failed`, String(error));
    }
    stage.finishedAt = this.host.now();
    await this.save(run.scan);
    this.progress(run, true);
  }

  /** Waits before the next try of a failed task; a cancel ends the wait at once. */
  private async pause(run: Run, ms: number): Promise<void> {
    const until = this.host.now() + ms;
    for (let left = ms; left > 0; left = until - this.host.now()) {
      this.check(run);
      await sleep(Math.min(500, left));
    }
    this.check(run);
  }

  private check(run: Run): void {
    if (run.cancelled) throw new Cancelled();
  }

  private async snapshot(run: Run): Promise<void> {
    const { scan } = run;
    const files: Array<{ path: string; size: number; modifiedAt: number }> = [];
    let cursor: string | undefined;
    let truncated = false;
    let gitFiltered = true;
    for (;;) {
      // The whole project, without the default 20 000 files and 512 KiB limits of the listing.
      const page = await this.host.listFiles(scan.projectPath, cursor, { all: true });
      gitFiltered &&= page.gitFiltered === true;
      files.push(...page.files);
      truncated = truncated || page.truncated;
      if (!page.nextCursor) break;
      cursor = page.nextCursor;
      this.check(run);
    }
    run.paths = files.map((f) => f.path).sort();
    for (const f of files) run.sizes.set(f.path, f.size);
    scan.coverage.filesListed = run.paths.length;
    scan.coverage.truncated = truncated;
    const n = run.paths.length;
    const tiles = Math.max(1, Math.min(TILE_COUNT, n));
    run.tiles = new Array(tiles).fill("w");
    run.paths.forEach((p, i) => run.tileOf.set(p, Math.floor((i * tiles) / Math.max(1, n))));
    run.isIgnored = await ignoreCheck(this.host, scan.projectPath, run.sizes, gitFiltered && !truncated);
    this.progress(run);
  }

  private async profile(run: Run): Promise<void> {
    const { scan } = run;
    const manifests = run.paths.filter((p) => MANIFEST_NAMES.includes(basename(p)));
    for (const p of manifests) {
      run.manifests[p] = (await this.host.readText(scan.projectPath, p).catch(() => ({ text: "" }))).text;
    }
    scan.profile = detectProfile(scan.projectName, run.paths, run.manifests);
  }

  private ruleContext(run: Run): RuleContext {
    return { profile: run.scan.profile as Profile, isIgnored: run.isIgnored, mode: run.scan.mode };
  }

  private async secrets(run: Run): Promise<void> {
    const { scan } = run;
    const ctx = this.ruleContext(run);
    // Hidden files are listed now; only ignored ones (.env.local) still need reading by name.
    const listed = new Set(run.paths);
    const hidden = hiddenCandidates(scan.profile?.packageDirs ?? []).filter((p) => !listed.has(p));
    let tooLarge = 0;
    const queue: Array<{ path: string; inGit: boolean; listed: boolean }> = [
      ...run.paths.map((p) => ({ path: p, inGit: !run.isIgnored(p), listed: true })),
      ...hidden.map((p) => ({ path: p, inGit: !run.isIgnored(p), listed: false })),
    ];
    const findings: Finding[] = [];
    let done = 0,
      scanned = 0;
    let index = 0;
    const worker = async () => {
      for (;;) {
        this.check(run);
        const item = queue[index++];
        if (!item) return;
        const tile = run.tileOf.get(item.path);
        if (tile !== undefined && run.tiles[tile] === "w") run.tiles[tile] = "s";
        let file: SourceFile | null = null;
        const size = run.sizes.get(item.path) ?? 0;
        try {
          if (size > FILE_LIMIT) tooLarge++;
          else file = await readSource(this.host, scan.projectPath, item.path, size, item.inGit);
        } catch {
          if (item.listed && scan.coverage.skipped.length < 50) scan.coverage.skipped.push(item.path);
        }
        if (file) {
          scanned++;
          run.hashes.set(file.path, file.hash);
          const started = Date.now();
          const result = await scanInChunks(file, ctx);
          findings.push(...result.findings);
          if (run.hints.length < MAX_HINTS) run.hints.push(...result.hints);
          for (const t of result.clientTables) run.clientTables.add(t);
          for (const c of result.checked) run.checked.add(c);
          if (result.envServerSecret) run.envServerSecret = true;
          if (/(^|\/)supabase\/.*\.sql$/.test(file.path)) run.migrations.push(file);
          if (/\.(m|c)?[jt]sx?$/.test(file.path) && isAuditCode(file.path))
            for (const name of packagesOf(file.text)) {
              const list = run.importers.get(name) ?? [];
              if (list.length < IMPORTERS_PER_PACKAGE) run.importers.set(name, [...list, file.path]);
            }
          if (/(^|\/)(next\.config\.[cm]?[jt]s|middleware\.[jt]s|vercel\.json)$/.test(file.path))
            run.headerConfigs.push(file);
          // Drawn on the tiles at once; they join the findings when every file is read.
          run.early.push(...result.findings);
          if (Date.now() - started > 20) await yieldNow();
        }
        done++;
        if (tile !== undefined && run.tiles[tile] === "s") run.tiles[tile] = "d";
        this.setFraction(run, "secrets", done / queue.length);
        if (done % 25 === 0) await yieldNow();
      }
    };
    await Promise.all(Array.from({ length: READ_CONCURRENCY }, worker));
    if (tooLarge)
      scan.notChecked.push({
        id: "too-large",
        text: `Не проверили ${tooLarge} ${plural(tooLarge, "файл", "файла", "файлов")} больше 5 МБ`,
        reason: "такие большие файлы не читаем",
      });
    if (scan.coverage.skipped.length)
      scan.notChecked.push({
        id: "unreadable",
        text: "Не удалось прочитать часть файлов",
        reason: scan.coverage.skipped.slice(0, 5).join(", "),
      });
    scan.coverage.filesScanned = scanned;
    run.early = [];
    for (const f of findings) this.addFinding(run, f);
    // Findings of Supabase need the client tables from every file.
    const supabase = scanSupabaseMigrations(run.migrations, run.clientTables);
    for (const f of supabase.findings) this.addFinding(run, f);
    run.hints.push(...supabase.hints);
    if (supabase.checked) run.checked.add("rls");
    const frame = scanFrameHeaders(scan.profile as Profile, run.headerConfigs);
    if (frame.finding) this.addFinding(run, frame.finding);
    if (frame.checked) run.checked.add("headers");
  }

  private async depsAndConfig(run: Run): Promise<void> {
    const { scan } = run;
    const settings = await this.host.settings();
    // Probe known names too, for hosts whose listing omits large lock files.
    const dirs = new Set(["", ...(scan.profile?.packageDirs ?? [])]);
    const candidates = new Set(run.paths.filter((p) => LOCKFILE_NAMES.includes(basename(p))));
    for (const d of dirs) for (const n of LOCKFILE_NAMES) candidates.add(join(d, n));
    const deps = [];
    let found = 0;
    for (const path of candidates) {
      this.check(run);
      let text: string;
      try {
        text = await this.host.readFile(scan.projectPath, path);
      } catch (error) {
        if (run.sizes.has(path) || /larger than/i.test(String(error)))
          scan.notChecked.push({
            id: `lock:${path}`,
            text: `Не проверили ${path}`,
            reason: "не удалось прочитать файл",
          });
        continue;
      }
      const manifest =
        run.manifests[siblingManifest(path)] ??
        (await this.host.readText(scan.projectPath, siblingManifest(path)).catch(() => ({ text: "" }))).text;
      try {
        const parsed = parseLockfile(path, text, manifest || undefined);
        if (parsed.length) found++;
        deps.push(...parsed);
      } catch {
        scan.notChecked.push({ id: `lock:${path}`, text: `Не проверили ${path}`, reason: "файл не удалось разобрать" });
      }
    }
    if (run.paths.some((p) => basename(p) === "bun.lockb"))
      scan.notChecked.push({
        id: "lock:bun.lockb",
        text: "Не проверили bun.lockb",
        reason: "его формат не читается, нужен текстовый bun.lock",
      });
    const unique = uniqueDependencies(deps);
    this.setFraction(run, "deps_config", 0.2);
    if (!unique.length) {
      if (!found && scan.profile?.packageDirs.length)
        scan.notChecked.push({
          id: "deps",
          text: "Не проверили библиотеки",
          reason: "нет lock-файла с точными версиями",
        });
      return;
    }
    if (!settings.checkLibraries) {
      scan.notChecked.push({ id: "deps", text: "Не проверили библиотеки", reason: "проверка выключена в настройках" });
      return;
    }
    try {
      const vulnIds: Array<string[] | null> = [];
      for (let i = 0; i < unique.length; i += OSV_CHUNK) {
        this.check(run);
        const chunk = unique.slice(i, i + OSV_CHUNK);
        try {
          vulnIds.push(...(await this.osvBatch(chunk.map(osvQuery))));
        } catch {
          vulnIds.push(...chunk.map(() => null));
          scan.notChecked.push({
            id: "osv-query",
            text: "Не проверили часть библиотек",
            reason: "Не получен полный ответ OSV",
          });
        }
        this.setFraction(run, "deps_config", 0.2 + (0.4 * (i + chunk.length)) / unique.length);
      }
      const ids = [...new Set(vulnIds.flatMap((list) => list ?? []))];
      const records = new Map<string, VulnInfo>();
      let next = 0;
      const fetchOne = async () => {
        for (;;) {
          const id = ids[next++];
          if (!id) return;
          this.check(run);
          const v = await this.vuln(id);
          if (v) records.set(id, v);
          this.setFraction(run, "deps_config", 0.6 + (0.4 * next) / Math.max(1, ids.length));
        }
      };
      await Promise.all(Array.from({ length: 6 }, fetchOne));
      await this.trimOsvCache([...records.keys()]).catch(() => undefined);
      if (records.size < ids.length)
        scan.notChecked.push({
          id: "osv-details",
          text: "Не получили часть описаний уязвимостей",
          reason: "База OSV вернула идентификаторы без подробностей",
        });
      const clean = vulnIds.filter((hits) => hits?.length === 0).length;
      const findings = unique.flatMap((dep, i) => {
        const ids = vulnIds[i];
        if (!ids?.length) return [];
        const vulns = ids.map((id) => records.get(id) ?? compactVuln({ id }));
        return [{ dep, vulns, ids, fixed: fixedVersion(vulns, dep) }];
      });
      // Fixed events from separate release lines can point to another affected version.
      // Ask about the exact proposed version before recommending it for this set of advisories.
      const proposals = findings.filter((item) => item.fixed !== null);
      for (let i = 0; i < proposals.length; i += OSV_CHUNK) {
        this.check(run);
        const batch = proposals.slice(i, i + OSV_CHUNK);
        try {
          const answers = await this.osvBatch(batch.map(({ dep, fixed }) => ({ ...osvQuery(dep), version: fixed })));
          batch.forEach((item, index) => {
            if (answers[index].some((id) => item.ids.includes(id))) item.fixed = null;
          });
        } catch {
          for (const item of batch) item.fixed = null;
          scan.notChecked.push({ id: "osv-fix", text: "Не подтвердили версии с исправлениями", reason: "Не получен полный ответ OSV" });
        }
      }
      for (const { dep, vulns, fixed } of findings) {
        const f = dependencyFinding(dep, vulns, fixed);
        if (scan.mode !== "quick" && f.severity === "critical") run.awaiting.add(f);
        this.addFinding(run, f);
      }
      if (clean) scan.passed.push({ id: "deps", text: PASSED.deps(clean) });
    } catch (error) {
      if (error instanceof Cancelled) throw error;
      scan.notChecked.push({
        id: "osv-query",
        text: "Не проверили библиотеки",
        reason: "не получилось связаться с базой уязвимостей",
      });
    }
  }

  async osvBatch(queries: unknown[]): Promise<string[][]> {
    const out: string[][] = queries.map(() => []);
    let pending = queries.map((q, i) => ({ q, i, token: undefined as string | undefined }));
    for (let round = 0; pending.length && round < 5; round++) {
      const body = JSON.stringify({
        queries: pending.map((p) => (p.token ? { ...(p.q as object), page_token: p.token } : p.q)),
      });
      const res = await this.retry(() =>
        this.host.fetch(OSV_BATCH, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body,
          timeoutMs: 60_000,
        }),
      );
      const data = JSON.parse(res.body);
      const next: typeof pending = [];
      if (!Array.isArray(data?.results) || data.results.length !== pending.length)
        throw new Error("Неполный ответ OSV");
      data.results.forEach((r: any, k: number) => {
        const p = pending[k];
        if (!r || typeof r !== "object" || Array.isArray(r) || ("vulns" in r && !Array.isArray(r.vulns)))
          throw new Error("Некорректный ответ OSV");
        for (const v of r.vulns ?? []) {
          if (!v || typeof v.id !== "string" || !v.id) throw new Error("В ответе OSV нет идентификатора");
          out[p.i].push(v.id);
        }
        if ("next_page_token" in r && typeof r.next_page_token !== "string")
          throw new Error("Некорректная страница OSV");
        if (r.next_page_token) next.push({ ...p, token: r.next_page_token });
      });
      pending = next;
    }
    if (pending.length) throw new Error("Получены не все страницы OSV");
    return out.map((ids) => [...new Set(ids)]);
  }

  /**
   * The OSV cache shares the plugin's 10 MB storage with the reports, so it keeps only the records
   * used most recently: the ones this check needed are touched, the oldest beyond the limit go.
   */
  private trimOsvCache(used: string[]): Promise<void> {
    return this.osvCache.run(async () => {
      const index = (await this.host.storage.get<Record<string, number>>(OSV_CACHE_INDEX)) ?? {};
      const now = this.host.now();
      for (const id of used) index[id] = now;
      const stale = Object.keys(index)
        .sort((a, b) => index[b] - index[a])
        .slice(OSV_CACHE_LIMIT);
      for (const id of stale) {
        await this.host.storage.delete(`osv:${id}`);
        delete index[id];
      }
      await this.host.storage.set(OSV_CACHE_INDEX, index);
    });
  }

  private async vuln(id: string): Promise<VulnInfo | null> {
    const key = `osv:${id}`;
    const cached = await this.host.storage.get<{ at: number; v: VulnInfo }>(key);
    if (cached && this.host.now() - cached.at < 7 * 24 * 3600_000) return cached.v;
    try {
      const res = await this.retry(() => this.host.fetch(OSV_VULN + encodeURIComponent(id), { timeoutMs: 30_000 }));
      const v = compactVuln(JSON.parse(res.body));
      if (v.id !== id) throw new Error("OSV вернула описание другой уязвимости");
      await this.host.storage.set(key, { at: this.host.now(), v }).catch(() => undefined);
      return v;
    } catch {
      return cached?.v ?? null;
    }
  }

  /** Two retries with 2 and 6 seconds pauses. */
  private async retry(
    call: () => Promise<{ status: number; body: string }>,
  ): Promise<{ status: number; body: string }> {
    let last: unknown;
    for (const pause of [0, 2000, 6000]) {
      if (pause) await sleep(pause);
      try {
        const res = await call();
        if (res.status >= 200 && res.status < 300) return res;
        last = new Error(`HTTP ${res.status}`);
        if (res.status >= 400 && res.status < 500 && res.status !== 429) break;
      } catch (error) {
        last = error;
      }
    }
    throw last;
  }

  // ---------- AI ----------

  private async ai(run: Run): Promise<void> {
    const { scan } = run;
    const available = await this.aiAvailable(scan.projectPath);
    if (!available.ok) throw new Error(available.reason ?? "Не получилось подключиться к ИИ");
    const settings = await this.host.settings();
    const workers = workersOf(settings);
    // The chosen model must still be offered here; otherwise the project's default is used.
    const offered = available.models?.some((m) => m.modelId === scan.modelId);
    if (!scan.modelId || !offered) scan.modelId = available.currentModelId || null;
    // The map and the texts need no deep reasoning: a faster model, if the settings name one.
    const draft = draftModelOf(settings, available.models ?? [], scan.modelId);
    const sessionIds = Array.from({ length: workers }, (_, i) => `sec-${scan.id}-${i}`);
    run.laneIds = sessionIds;
    run.laneCount = workers;
    for (const [i, id] of sessionIds.entries()) {
      await this.host.agent.open(id, scan.projectPath, i === 0 && draft ? draft : scan.modelId);
      run.sessions.add(id);
    }
    const profile = scan.profile as Profile;
    let preamble = `Проект ${scan.projectName}. Профиль: ${JSON.stringify(profile).slice(0, 2000)}`;

    const known = new Set(run.paths);
    /** `challenge`: a critical AI finding that gets an independent second look before it stays critical. */
    type VerifyItem = { id: string; candidate: Candidate; rule?: Finding; challenge?: Finding };
    /**
     * `retried`: an audit that stalled once runs again whole before it is split. `attempt` counts
     * tries after a failure of the model service, `notBefore` holds the task until its next try.
     */
    type Retry = { attempt?: number; notBefore?: number };
    type Task =
      | ({ kind: "audit"; area: MapArea; retried?: boolean } & Retry)
      | ({ kind: "verify"; items: VerifyItem[] } & Retry);
    const queue: Task[] = [];
    let candidateNo = 0;
    const state = (scan.aiState ??= { map: null, pending: [] });
    /** Candidates waiting for a verifier, saved with the scan so a resume does not lose them. */
    const remember = (items: VerifyItem[]) =>
      state.pending.push(...items.map((x) => ({ id: x.id, candidate: x.candidate })));
    const forget = (items: VerifyItem[]) => {
      const done = new Set(items.map((x) => x.id));
      state.pending = state.pending.filter((p) => !done.has(p.id));
    };
    /** Candidates of one file go to one verifier together, a few at a time. */
    const pushVerify = (items: VerifyItem[]) => {
      const byFile = new Map<string, VerifyItem[]>();
      for (const item of items) byFile.set(item.candidate.file, [...(byFile.get(item.candidate.file) ?? []), item]);
      for (const list of byFile.values())
        for (let i = 0; i < list.length; i += VERIFY_BATCH)
          queue.push({ kind: "verify", items: list.slice(i, i + VERIFY_BATCH) });
    };
    // Rule candidates need no map: the other agents verify them while the cartographer works.
    pushVerify(
      scan.findings
        .filter((f) => f.needsVerify && f.status === "open")
        .map((rule) => ({ id: rule.id, rule, candidate: ruleAsCandidate(rule) })),
    );
    // A known vulnerability is critical only if the project uses the weak spot: the verifier
    // looks at the files that import the library, or, for one another library pulls in, searches
    // the code for the setting or the call that makes it reachable.
    pushVerify(
      scan.findings
        // Checked on an earlier run of this scan: not again after «Проверить пропущенное».
        .filter((f) => f.dependency && f.severity === "critical" && f.status === "open" && f.needsVerify !== false)
        .map((rule) => ({
          id: rule.id,
          rule,
          candidate: dependencyCandidate(rule, run.importers.get(rule.dependency!.name) ?? []),
        })),
    );
    // Candidates of a scan that stopped before their verifier came: their areas are done.
    const carried = state.pending.map((p) => ({ id: `c${++candidateNo}`, candidate: p.candidate as Candidate }));
    state.pending = [];
    pushVerify(carried);
    remember(carried);
    let doneTasks = 0,
      busy = 0,
      plannedAudits = 0,
      mapReady = false;
    const total = () => plannedAudits * 3 + queue.filter((t) => t.kind === "verify").length + doneTasks;
    // A resumed scan: findings from before the stop still get grouped and their texts.
    const aiFindings: Finding[] = scan.findings.filter((f) => f.source === "ai");
    const critical = (c: Candidate) => severityFor(c.impact, c.attacker) === "critical";
    const pick = () => {
      // Critical candidates first, then audits by area weight, then the rest of the candidates.
      // A task waiting for its next try stays in the queue until its time.
      const now = this.host.now();
      const ready = (t: Task) => !t.notBefore || t.notBefore <= now;
      const i = queue.findIndex((t) => ready(t) && t.kind === "verify" && t.items.some((x) => critical(x.candidate)));
      const j = i >= 0 ? i : queue.findIndex(ready);
      return j >= 0 ? queue.splice(j, 1)[0] : undefined;
    };

    // 1. Map: from the tree and the key files given inline, with a few reads of its own at most.
    let map: ProjectMap = fallbackMap([]);
    const buildMap = async () => {
      let drawn: ProjectMap | null = null;
      const saved = state.map as ProjectMap | null;
      if (saved?.areas?.length) map = saved;
      else
        try {
          run.aiPhase = "map";
          run.usedSessions.add(sessionIds[0]);
          this.assign(run, sessionIds[0], "Картограф", "Составляет карту проверки: где данные, как работает вход");
          this.beginTask(run, sessionIds[0], "map", "Карта");
          let keys: Array<{ path: string; text: string }> = [];
          for (const path of keyFiles(run.paths, run.sizes)) {
            const r = await this.host.readText(scan.projectPath, path).catch(() => null);
            if (r && r.hash !== null) keys.push({ path, text: r.text });
          }
          // Without a map the areas are cut by folders and the auditors know nothing of the login and
          // the data stores: worth waiting out a failure of the model service.
          for (let attempt = 0; ; attempt++) {
            try {
              drawn = (await this.ask(
                run,
                sessionIds[0],
                mapPrompt(scan.projectName, profile, fileTree(run.paths), keys, MAP_READS),
                MAP_SCHEMA,
                MAP_READS + 5,
                preamble,
              )) as ProjectMap;
              break;
            } catch (error) {
              const kind = failureKind(error);
              if (error instanceof Cancelled || kind === "task" || attempt >= RETRY_DELAYS_MS.length) throw error;
              this.host.log("warn", "map failed, trying again", String(error));
              // Too big: the key files go, the agent opens what it needs itself.
              if (kind === "too_big") keys = [];
              else await this.pause(run, RETRY_DELAYS_MS[attempt]);
              await this.freshContext(run, sessionIds[0], draft ?? scan.modelId);
            }
          }
          this.endTask(run, sessionIds[0], null);
        } catch (error) {
          this.endTask(run, sessionIds[0], error);
          if (error instanceof Cancelled) throw error;
          this.host.log("warn", "map failed", String(error));
          scan.notChecked.push({
            id: "map",
            text: "ИИ не составил карту проекта, области проверки выбраны по папкам",
            reason: humanError(error),
          });
        }
      if (!saved?.areas?.length) {
        const auditable = auditablePaths(run.paths, profile);
        map = drawn?.areas?.length ? drawn : fallbackMap(auditable, run.sizes);
        // Sized by the project: folders become files, big areas are split, code outside the map
        // gets areas of its own.
        map.areas = planAreas(map, auditable, run.sizes);
        // The standard check audits the riskiest areas only; the full one all of them.
        if (scan.mode === "standard") map.areas = focusAreas(map, map.areas);
        state.map = map;
      }
      preamble = `${preamble}\nКарта: ${JSON.stringify({ auth: map.auth, dataStores: map.dataStores }).slice(0, 2000)}`;
      const areas = map.areas
        .filter((a) => !scan.doneAreas?.includes(a.id))
        .sort((a, b) => riskScore(map, b) - riskScore(map, a));
      queue.push(...areas.map((area) => ({ kind: "audit" as const, area })));
      plannedAudits = areas.length;
      mapReady = true;
      run.aiPhase = "audit";
      this.setFraction(run, "ai", 0.15 + (0.75 * doneTasks) / Math.max(1, total()));
    };

    /** Rule findings whose verifier failed for good: their severity is the rule's guess. */
    const unverified: Array<{ finding: Finding; reason: string }> = [];
    let aborted = false;
    const worker = async (sessionId: string) => {
      while (!aborted) {
        this.check(run);
        const task = pick();
        if (!task) {
          run.agents.delete(sessionId);
          if (mapReady && queue.length === 0 && busy === 0) return;
          await sleep(200);
          continue;
        }
        busy++;
        /** The task went back to the queue: its candidates still wait for a verdict. */
        let requeued = false;
        try {
          await this.freshContext(run, sessionId);
          if (task.kind === "audit") {
            this.assign(run, sessionId, "Аудитор", `Проверяет область «${task.area.title}»`);
            this.beginTask(run, sessionId, "audit", task.area.title);
            const areaHints = run.hints.filter((h) => task.area.files.includes(h.file)).slice(0, 60);
            const code = await this.areaCode(run, task.area);
            const value = (await this.ask(
              run,
              sessionId,
              auditPrompt(scan.projectName, task.area, map, areaHints, undefined, code, profile.kind, code.related),
              AUDIT_SCHEMA,
              AUDIT_TOOLS,
              preamble,
            )) as {
              candidates: Candidate[];
              checked: string[];
            };
            const candidates = (value.candidates ?? [])
              .map(normalizeCandidate)
              .filter((c) => c.title && known.has(c.file) && worthVerifying(c));
            const items = candidates.map((candidate) => ({ id: `c${++candidateNo}`, candidate }));
            pushVerify(items);
            remember(items);
            for (const f of code.inline) run.auditRead.add(f.path);
            for (const path of task.area.files) if (run.taskReads.get(sessionId)?.has(path)) run.auditRead.add(path);
            scan.auditedPaths = [...run.auditRead];
            if (task.area.files.every((path) => run.auditRead.has(path)) && !candidates.length && value.checked?.length)
              scan.passed.push({ id: `area:${task.area.id}`, text: `${task.area.title}: ИИ проблем не нашёл` });
            (scan.doneAreas ??= []).push(task.area.id);
          } else {
            const first = task.items[0];
            const checking = first.rule ? first.rule.human.title : first.candidate.title;
            const label = hasJargon(checking) ? (CATEGORY_TITLES[first.candidate.category] ?? checking) : checking;
            const more = task.items.length > 1 ? ` и ещё ${task.items.length - 1}` : "";
            this.assign(
              run,
              sessionId,
              "Проверяющий",
              `${first.challenge ? "Ещё раз проверяет критичное" : "Перепроверяет"}: ${label}${more}`,
            );
            this.beginTask(run, sessionId, "verify", `${first.candidate.file} · ${task.items.length}`);
            const value = (await this.ask(
              run,
              sessionId,
              verifyPrompt(
                task.items.map((x) => ({
                  id: x.id,
                  candidate: x.rule && !x.rule.dependency ? techView(x.rule) : x.candidate,
                })),
                await this.candidateCode(
                  run,
                  task.items.map((x) => x.candidate),
                ),
                profile.kind,
                first.challenge?.dev.summary,
              ),
              VERIFY_SCHEMA,
              VERIFY_TOOLS,
              preamble,
            )) as { verdicts?: Array<Verdict & { id: string }> };
            for (const item of task.items) {
              const found = (value.verdicts ?? []).find((v) => v.id === item.id);
              const verdict = found ? normalizeVerdict(found, item.candidate) : null;
              if (item.challenge) {
                if (verdict && verdict.verdict !== "confirmed") doubt(item.challenge, verdict.reason);
                else if (verdict?.critical === false && !keepsCritical(verdict.impact, verdict.attacker))
                  soften(item.challenge, verdict);
                continue;
              }
              if (item.rule) {
                if (verdict) applyRuleVerdict(item.rule, verdict, scan);
                continue;
              }
              if (verdict?.verdict === "rejected") {
                scan.rejected.push({
                  category: item.candidate.category,
                  file: item.candidate.file,
                  reason: verdict.reason?.slice(0, 200) ?? "",
                });
                continue;
              }
              // No verdict for it: shown as minor with «Стоит проверить».
              const f = aiFinding(item.candidate, verdict, run.hashes.get(item.candidate.file) ?? null);
              if (f) {
                aiFindings.push(f);
                // A wrong «critical» costs the owner the most: it gets a second, independent look,
                // and is not shown before it.
                if (f.severity === "critical" && f.verdict === "confirmed") {
                  run.awaiting.add(f);
                  queue.push({ kind: "verify", items: [{ id: f.id, candidate: item.candidate, challenge: f }] });
                }
                this.addFinding(run, f);
              }
            }
          }
          this.endTask(run, sessionId, null);
        } catch (error) {
          this.endTask(run, sessionId, error);
          if (error instanceof Cancelled) throw error;
          const kind = failureKind(error);
          const attempt = task.attempt ?? 0;
          const splitInto = (area: MapArea, halves: [MapArea, MapArea], next: Retry) => {
            queue.push(...halves.map((half) => ({ kind: "audit" as const, area: half, ...next })));
            // The saved map gets the halves too: a resume skips the ones already done.
            map.areas = map.areas.flatMap((a) => (a.id === area.id ? halves : [a]));
            plannedAudits += 1;
          };
          // A stall is often the model or the network, not the area: one more try of the same area
          // in a new process. An agent that went in circles, or stalled twice, gets it in halves.
          const stuck = task.kind === "audit" && isStuck(error);
          const halves = stuck && (error instanceof Looped || task.retried) ? splitArea(task.area) : null;
          if (kind !== "task" && attempt < RETRY_DELAYS_MS.length) {
            // The model service failed, not the task; or the code did not fit: the area goes in halves
            // at once, a verifier and an area that cannot be split wait and try again.
            requeued = true;
            const parts = kind === "too_big" && task.kind === "audit" ? splitArea(task.area) : null;
            if (task.kind === "audit" && parts) splitInto(task.area, parts, { attempt: attempt + 1 });
            else {
              queue.push({ ...task, attempt: attempt + 1, notBefore: this.host.now() + RETRY_DELAYS_MS[attempt] });
              if (task.kind === "audit") plannedAudits += 1;
            }
            this.host.log("warn", `${task.kind} failed, trying again`, String(error));
          } else if (stuck && !halves && !task.retried && !(error instanceof Looped)) {
            queue.push({ ...task, retried: true });
            plannedAudits += 1;
          } else if (task.kind === "audit" && halves) {
            splitInto(task.area, halves, {});
          } else if (task.kind === "audit")
            scan.notChecked.push({
              id: `area:${task.area.id}`,
              text: `Не успели проверить область «${task.area.title}»`,
              reason: humanError(error),
            });
          else
            for (const item of task.items) {
              // A failed second look leaves the first verdict as it was; the report says it was not checked.
              if (item.rule) unverified.push({ finding: item.rule, reason: humanError(error) });
              if (item.rule || item.challenge) continue;
              // Unverified candidate: shown as minor with «Стоит проверить».
              const f = aiFinding(item.candidate, null, run.hashes.get(item.candidate.file) ?? null);
              if (f) {
                aiFindings.push(f);
                this.addFinding(run, f);
              }
            }
        } finally {
          // A cancelled verifier did not decide: its candidates wait for «Продолжить». A requeued one
          // decides on its next try.
          if (task.kind === "verify" && !run.cancelled && !requeued) forget(task.items);
          // Decided, or the check failed and the first verdict stands: shown either way.
          if (task.kind === "verify" && !requeued)
            for (const x of task.items) {
              if (x.rule) run.awaiting.delete(x.rule);
              if (x.challenge) run.awaiting.delete(x.challenge);
            }
          busy--;
          doneTasks++;
          this.setFraction(run, "ai", 0.15 + (0.75 * doneTasks) / Math.max(1, total()));
          await this.save(scan);
        }
      }
    };
    const jobs = [buildMap().then(() => worker(sessionIds[0])), ...sessionIds.slice(1).map(worker)];
    try {
      await Promise.all(jobs);
    } finally {
      aborted = true;
      await Promise.allSettled(jobs);
    }

    run.agents.clear();
    const stillThere = unverified.filter((x) => scan.findings.includes(x.finding) && x.finding.needsVerify !== false);
    if (stillThere.length)
      scan.notChecked.push({
        id: "verify",
        text: `ИИ не перепроверил ${stillThere.length} ${plural(stillThere.length, "находку", "находки", "находок")} правил и библиотек, их серьёзность определена без проверки кода`,
        reason: stillThere[0].reason,
      });
    run.aiPhase = "texts";
    // 3. One problem seen from several places becomes one finding, then human texts for the rest,
    // ten at a time, on every lane at once.
    const kept = await this.groupFindings(run, sessionIds[0], aiFindings, preamble, draft ?? scan.modelId);
    aiFindings.splice(0, aiFindings.length, ...kept);
    const batches: Finding[][] = [];
    for (let i = 0; i < aiFindings.length; i += 10) batches.push(aiFindings.slice(i, i + 10));
    let nextBatch = 0;
    const writer = async (sessionId: string) => {
      for (;;) {
        this.check(run);
        const batch = batches[nextBatch++];
        if (!batch) return void run.agents.delete(sessionId);
        await this.writeTexts(run, sessionId, batch, preamble, draft ?? scan.modelId);
      }
    };
    await Promise.all(sessionIds.slice(0, Math.max(1, Math.min(sessionIds.length, batches.length))).map(writer));
    run.agents.clear();
    this.logTaskStats(run);
    // The map stays while some areas are not checked: «Проверить пропущенное» audits only them.
    if (!scan.notChecked.some((c) => c.id.startsWith("area:"))) delete scan.aiState;
    this.setFraction(run, "ai", 1);
  }

  /**
   * Findings with one root cause merged into the most serious of them: one prompt over a short
   * description of all AI findings, without tools. Whatever goes wrong, the findings stay as they were.
   */
  private async groupFindings(
    run: Run,
    sessionId: string,
    findings: Finding[],
    preamble: string,
    model: string | null,
  ): Promise<Finding[]> {
    if (findings.length < 3) return findings;
    let groups: Array<{ ids?: string[] }> = [];
    let align: Alignment[] = [];
    try {
      await this.freshContext(run, sessionId, model);
      this.assign(run, sessionId, "Автор текстов", "Сводит находки с одной причиной");
      this.beginTask(run, sessionId, "group", `${findings.length}`);
      const value = (await this.ask(
        run,
        sessionId,
        groupPrompt(findings.map(groupView), sharedPlaces(findings)),
        GROUP_SCHEMA,
        0,
        preamble,
      )) as { groups?: Array<{ ids?: string[] }>; align?: Alignment[] };
      this.endTask(run, sessionId, null);
      groups = value.groups ?? [];
      align = value.align ?? [];
    } catch (error) {
      this.endTask(run, sessionId, error);
      if (error instanceof Cancelled) throw error;
      return findings;
    }
    const merged = new Set<Finding>();
    for (const group of groups) {
      const members = [...new Set(group.ids ?? [])]
        .map((id) => findings.find((f) => f.id === id))
        .filter((f): f is Finding => !!f && !merged.has(f));
      if (members.length < 2) continue;
      for (const dup of mergeGroup(members)) merged.add(dup);
    }
    const kept = merged.size ? findings.filter((f) => !merged.has(f)) : findings;
    if (merged.size) run.scan.findings = run.scan.findings.filter((f) => !merged.has(f));
    for (const a of align) alignSeverity(kept, a);
    return kept;
  }

  /** Plain-language texts for a batch of AI findings; the fallbacks fill whatever the agent left out. */
  private async writeTexts(
    run: Run,
    sessionId: string,
    batch: Finding[],
    preamble: string,
    model: string | null,
  ): Promise<void> {
    try {
      await this.freshContext(run, sessionId, model);
      this.assign(run, sessionId, "Автор текстов", "Пишет понятные описания найденного");
      this.beginTask(run, sessionId, "texts", `${batch.length}`);
      const value = (await this.ask(run, sessionId, textsPrompt(batch.map(techView)), TEXTS_SCHEMA, 3, preamble)) as {
        items: Array<{
          id: string;
          title: string;
          where: string;
          risk: string;
          aiWillDo: string;
          manualSteps: string[];
          devSummary: string;
          cwe?: string;
          sameAs?: string;
        }>;
      };
      this.endTask(run, sessionId, null);
      const items = value.items ?? [];
      /** A finding merged away, and the one that speaks for it now. */
      const replaced = new Map<Finding, Finding>();
      const current = (x: Finding) => {
        while (replaced.has(x)) x = replaced.get(x)!;
        return x;
      };
      for (const item of items) {
        const found = batch.find((x) => x.id === item.id);
        // A finding merged away already: the one that speaks for it has texts of its own.
        if (!found || replaced.has(found)) continue;
        const f = found;
        const named = item.sameAs && item.sameAs !== item.id ? batch.find((x) => x.id === item.sameAs) : null;
        const target = named ? current(named) : null;
        if (named && target && target !== f && !items.find((x) => x.id === named.id)?.sameAs) {
          const [dropped] = mergeGroup([target, f]);
          replaced.set(dropped, dropped === f ? target : f);
          run.scan.findings = run.scan.findings.filter((x) => x !== dropped);
          if (dropped === f) continue;
        }
        f.human = {
          title: plainTitle(item.title, f.category, f.impact),
          where: item.where || f.locations[0].file,
          risk: clip(item.risk, 200),
          aiWillDo: clip(item.aiWillDo, 200),
          manualSteps: (item.manualSteps ?? []).slice(0, 4).map((text, k) => ({ id: `s${k}`, text, done: false })),
        };
        f.dev.summary = withoutProcessTalk(item.devSummary || f.dev.summary);
        f.dev.cwe = item.cwe;
      }
    } catch (error) {
      this.endTask(run, sessionId, error);
      if (error instanceof Cancelled) throw error;
    }
    for (const f of batch) {
      if (!f.human.risk) f.human.risk = f.dev.attack?.slice(0, 160) ?? "";
      if (!f.human.aiWillDo) f.human.aiWillDo = "Устранит причину и перепроверит результат.";
    }
  }

  /**
   * The file of a batch of candidates for the verifier's prompt, so it starts on the code instead of
   * opening it: whole when it is small, otherwise the lines around all the places.
   */
  private async candidateCode(run: Run, candidates: Candidate[]): Promise<CandidateCode | null> {
    const file = candidates[0].file;
    // A lock file says nothing about how the project uses a library and costs a lot of tokens.
    if (LOCKFILE_NAMES.includes(basename(file))) return null;
    if ((run.sizes.get(file) ?? 0) > AREA_BYTES * 8) return null;
    const r = await this.host.readText(run.scan.projectPath, file).catch(() => null);
    if (!r || r.hash === null) return null;
    if (r.text.length <= VERIFY_WHOLE_BYTES) return { path: file, text: r.text, firstLine: 1, whole: true };
    return codeAround(file, r.text, candidates, VERIFY_LINES);
  }

  /**
   * The code of an area, read by the plugin for the prompt: one model pass instead of a tool call
   * and a model turn per file. Files too big for an area, binary or unreadable ones are left for the
   * agent to open itself. Declarations of the files the area imports come along, so a path of
   * attack that leaves the area is visible without opening anything.
   */
  private async areaCode(run: Run, area: MapArea): Promise<AreaCode> {
    const code: AreaCode = { inline: [], open: [], related: [] };
    const inArea = new Set(area.files);
    const imported = new Set<string>();
    const known = new Set(run.paths);
    for (const path of area.files) {
      this.check(run);
      if ((run.sizes.get(path) ?? 0) > AREA_BYTES) {
        code.open.push(path);
        // Its map instead of its code: the agent opens the functions it needs, not the whole file.
        const big = await this.host.readText(run.scan.projectPath, path).catch(() => null);
        if (big && big.hash !== null) {
          (code.outlines ??= []).push({ path, lines: outlineOf(big.text) });
          for (const dep of importsOf(path, big.text, known))
            if (!inArea.has(dep) && isAuditCode(dep)) imported.add(dep);
        }
        continue;
      }
      const r = await this.host.readText(run.scan.projectPath, path).catch(() => null);
      if (!r || r.hash === null) {
        code.open.push(path);
        continue;
      }
      code.inline.push({ path, text: r.text });
      for (const dep of importsOf(path, r.text, known)) if (!inArea.has(dep) && isAuditCode(dep)) imported.add(dep);
      const tile = run.tileOf.get(path);
      if (tile !== undefined) run.pulse.set(tile, this.host.now() + 1500);
    }
    let lines = 0;
    for (const path of [...imported].slice(0, RELATED_FILES)) {
      if (lines >= RELATED_LINES) break;
      let signatures = run.signatures.get(path);
      if (!signatures) {
        const r = await this.host.readText(run.scan.projectPath, path).catch(() => null);
        signatures = r && r.hash !== null ? signaturesOf(r.text) : [];
        run.signatures.set(path, signatures);
      }
      if (!signatures.length) continue;
      const take = signatures.slice(0, RELATED_LINES - lines);
      code.related!.push({ path, lines: take });
      lines += take.length;
    }
    this.progress(run);
    return code;
  }

  /** What a task cost: kept on the scan to see where the time and the tokens go. */
  private beginTask(run: Run, sessionId: string, kind: TaskStat["kind"], label: string): void {
    if (kind === "audit") run.taskReads.set(sessionId, new Set());
    run.stats.set(sessionId, {
      kind,
      label: label.slice(0, 80),
      ms: this.host.now(),
      tokens: 0,
      prompts: 0,
      outcome: "ok",
    });
  }

  private endTask(run: Run, sessionId: string, error: unknown): void {
    const stat = run.stats.get(sessionId);
    if (!stat) return;
    run.stats.delete(sessionId);
    run.taskReads.delete(sessionId);
    stat.ms = this.host.now() - stat.ms;
    if (error) stat.outcome = taskOutcome(error);
    const tasks = (run.scan.usage.tasks ??= []);
    tasks.push(stat);
    if (tasks.length > MAX_TASK_STATS) tasks.splice(0, tasks.length - MAX_TASK_STATS);
  }

  /** One log line per kind of task: how many, how long, how many tokens, what went wrong. */
  private logTaskStats(run: Run): void {
    const byKind = new Map<string, TaskStat[]>();
    for (const t of run.scan.usage.tasks ?? []) byKind.set(t.kind, [...(byKind.get(t.kind) ?? []), t]);
    const parts = [...byKind.entries()].map(([kind, list]) => {
      const ms = list.reduce((n, t) => n + t.ms, 0);
      const tokens = list.reduce((n, t) => n + t.tokens, 0);
      const bad = list.filter((t) => t.outcome !== "ok").map((t) => t.outcome);
      return `${kind}: ${list.length} задач, в среднем ${Math.round(ms / list.length / 1000)} с и ${Math.round(tokens / list.length / 1000)} тыс. токенов${bad.length ? `, сбои: ${bad.join(", ")}` : ""}`;
    });
    if (parts.length) this.host.log("info", "ai stats", parts.join("; "));
  }

  /**
   * One prompt plus one more turn in the same context when the answer is missing or breaks the
   * schema, or the agent looped, stalled or spent its budget; secrets are masked in the answer.
   */
  private async ask(
    run: Run,
    sessionId: string,
    prompt: string,
    schema: Record<string, unknown>,
    /** null: as many tool calls as the task needs; the loop guard and IDLE_MS hold the agent. */
    maxToolCalls: number | null,
    preamble: string,
  ): Promise<unknown> {
    const request = {
      sessionId,
      prompt,
      preamble,
      outputSchema: schema,
      maxToolCalls,
      timeoutMs: null,
      idleTimeoutMs: IDLE_MS,
    };
    const send = async (r: typeof request) => {
      try {
        return await this.host.agent.prompt(r);
      } catch (error) {
        this.check(run);
        if (run.looping.delete(sessionId)) throw new Looped();
        throw error;
      }
    };
    run.scan.usage.agentPrompts++;
    const stat = run.stats.get(sessionId);
    if (stat) stat.prompts++;
    let result;
    try {
      result = await send(request);
    } catch (error) {
      // One more turn in the same context instead of throwing the work away: the agent spent its
      // budget, went in circles, went quiet, gave no answer or a broken one. The first three must
      // answer without tools. A stall is mostly a hung model request: Koda stops the turn but keeps
      // the process, so what the agent read in the last quarter of an hour is still there.
      const text = String(error);
      const looped = error instanceof Looped;
      // A stopped process took the conversation with it: asking it to finish would get an empty answer.
      const stalled = !looped && /did nothing/i.test(text) && !/process was stopped/i.test(text);
      const budget = !looped && /tool calls/i.test(text);
      const noAnswer = /without an answer/i.test(text);
      const broken = /schema|json|valid/i.test(text);
      if (!looped && !stalled && !budget && !noAnswer && !broken) throw error;
      if (stalled) this.host.log("warn", "agent stalled", "asking for what it has checked");
      run.scan.usage.agentPrompts++;
      if (stat) stat.prompts++;
      // Tool call ids restart with the new prompt: the loop guard counts its calls afresh.
      this.forgetCalls(run, sessionId);
      try {
        result = await send({
          ...request,
          prompt: looped
            ? FINISH_ON_LOOP
            : stalled
              ? FINISH_ON_STALL
              : budget
                ? FINISH_ON_BUDGET
                : noAnswer
                  ? "Ты закончил без ответа. Верни результат того, что уже проверил, строго по схеме."
                  : `Ответ не прошёл проверку схемы: ${text.slice(0, 300)}. Верни JSON строго по схеме.`,
          maxToolCalls: looped || stalled || budget ? 0 : request.maxToolCalls,
        });
      } catch (second) {
        if (second instanceof Cancelled) throw second;
        // The area of an agent that kept circling or stayed quiet is retried as before.
        throw looped || stalled ? error : second;
      }
    }
    this.check(run);
    return scrubSecrets(result.value);
  }

  private onAgentEvent(event: AgentEvent): void {
    for (const run of this.runs.values()) {
      if (!run.sessions.has(event.sessionId)) continue;
      if (event.type === "usage" && event.usage) {
        run.scan.usage.promptTokens += event.usage.promptTokens;
        const stat = run.stats.get(event.sessionId);
        if (stat) stat.tokens += event.usage.promptTokens;
      }
      if (event.type === "activity" && event.activity) {
        const activity = event.activity;
        const callKey = `${event.sessionId}/${(activity as { id?: string }).id ?? ""}`;
        // The CLI sends no title with the end of a call, and Koda without the fix passes it on as is:
        // the file of a finished read comes from its start, for the agent's line and the area's coverage.
        let path = activity.tool === "read" ? this.projectPathIn(run, activity.text ?? "") : null;
        if (activity.tool === "read") {
          if (path) run.callPaths.set(callKey, path);
          else path = run.callPaths.get(callKey) ?? null;
          if (activity.status !== "running") run.callPaths.delete(callKey);
        }
        if (path) {
          if (activity.status === "done") run.taskReads.get(event.sessionId)?.add(path);
          const tile = run.tileOf.get(path);
          if (tile !== undefined) run.pulse.set(tile, this.host.now() + 1500);
        }
        const now = describeActivity(activity, path);
        const agent = run.agents.get(event.sessionId);
        if (agent) {
          agent.action = now.text;
          agent.kind = now.kind;
        }
        // A tool call gets one journal entry. Its start often has no file yet; the update that
        // brings the path rewrites the same entry instead of adding a second one.
        if (activity.kind === "tool") {
          const id = (activity as { id?: string }).id ?? `${activity.tool}:${activity.text}`;
          const key = `${event.sessionId}/${id}`;
          const existing = run.feedIndex.get(key);
          if (existing) {
            if (now.specific || !existing.specific)
              Object.assign(existing, { text: now.text, kind: now.kind, specific: now.specific });
          } else {
            run.seenActivities.add(key);
            const item: FeedItem = {
              role: agent?.role ?? "ИИ",
              text: now.text,
              kind: now.kind,
              at: this.host.now(),
              specific: now.specific,
            };
            run.feedIndex.set(key, item);
            run.feed.push(item);
            if (run.feed.length > FEED_SIZE) {
              const dropped = run.feed.splice(0, run.feed.length - FEED_SIZE);
              for (const [k, v] of run.feedIndex) if (dropped.includes(v)) run.feedIndex.delete(k);
            }
          }
          if (activity.status !== "running")
            this.countRepeat(run, event.sessionId, key, activity.tool === "read" ? readRange(activity.input) : null);
          // A failed call (a result the schema rejected, a refused tool) leaves a trace for diagnosis.
          if (activity.status === "failed")
            this.host.log(
              "warn",
              "agent tool failed",
              `${agent?.role ?? "ИИ"}: ${activity.text}${activity.detail ? ` — ${activity.detail}` : ""}`,
            );
        }
        this.progress(run);
      }
    }
  }

  /**
   * Loop guard instead of a tool-call limit: the same file read or the same search over and over
   * within one task stops the prompt, and the area is retried in halves.
   */
  private countRepeat(run: Run, sessionId: string, key: string, range: string | null): void {
    const entry = run.feedIndex.get(key);
    if (!entry?.specific) return;
    let r = run.repeats.get(sessionId);
    if (!r) run.repeats.set(sessionId, (r = { counts: new Map(), counted: new Set() }));
    if (r.counted.has(key)) return;
    r.counted.add(key);
    // Parts of a big file are different reads: the audit asks to open only the lines it needs.
    // The same part over and over is a loop like the same search.
    const repeat = range ? `${entry.text} ${range}` : entry.text;
    const n = (r.counts.get(repeat) ?? 0) + 1;
    r.counts.set(repeat, n);
    const limit = entry.kind === "read" && !range ? READ_REPEATS : LOOP_REPEATS;
    if (n >= limit && !run.looping.has(sessionId)) {
      run.looping.add(sessionId);
      this.host.log("warn", "agent loop", entry.text);
      void this.host.agent.cancel(sessionId).catch(() => undefined);
    }
  }

  /**
   * Every task starts from an empty context. A warm session keeps the conversation, so without this
   * each next area carried all the files read for the previous ones: the model got slower with every
   * task and a full check of a big project took tens of millions of input tokens. The new process
   * gets the preamble (project profile and map) with its first prompt.
   */
  private async freshContext(run: Run, sessionId: string, model = run.scan.modelId): Promise<void> {
    if (run.usedSessions.has(sessionId)) {
      // A new session in the same process is enough; Koda without it gets a new process.
      const reset = this.host.agent.reset;
      const done = reset
        ? await reset(sessionId).then(
            () => true,
            () => false,
          )
        : false;
      if (!done) await this.host.agent.close(sessionId).catch(() => undefined);
    }
    // Opening an open session only changes its model (a new process starts with the next prompt).
    await this.host.agent.open(sessionId, run.scan.projectPath, model);
    run.usedSessions.add(sessionId);
  }

  /** Marks what a session is busy with; the action line fills in from its activity. */
  private assign(run: Run, sessionId: string, role: string, task: string): void {
    run.agents.set(sessionId, { role, task, action: "Начинает", kind: "think" });
    this.forgetCalls(run, sessionId);
    this.progress(run);
  }

  /** Tool call ids restart with every prompt of a session: forget the ones of the previous prompt. */
  private forgetCalls(run: Run, sessionId: string): void {
    run.repeats.delete(sessionId);
    run.looping.delete(sessionId);
    for (const key of [...run.seenActivities]) if (key.startsWith(`${sessionId}/`)) run.seenActivities.delete(key);
    for (const key of [...run.feedIndex.keys()]) if (key.startsWith(`${sessionId}/`)) run.feedIndex.delete(key);
  }

  /** The project file an activity title names, if any. */
  private projectPathIn(run: Run, text: string): string | null {
    return resolveProjectPath(run.paths, run.tileOf, text);
  }

  // ---------- report ----------

  private async report(run: Run): Promise<void> {
    const { scan } = run;
    const dismissed =
      (await this.host.storage.get<Record<string, { reason: string; at: number }>>(dismissedKey(scan.projectPath))) ??
      {};
    // The report shows everything as decided; whatever was not checked keeps its first verdict.
    run.awaiting.clear();
    let findings = dedupe(scan.findings);
    // Rule findings that needed AI confirmation stay «Стоит проверить» in quick mode or when the AI did not run.
    for (const f of findings) if (f.needsVerify) f.severity = f.verdict === "confirmed" ? f.severity : "minor";
    applyDismissed(findings, dismissed);
    findings = findings.sort(compareFindings);
    scan.findings = findings;
    const passed: CheckLine[] = scan.passed.filter((p) => p.id === "deps" || p.id.startsWith("area:"));
    const has = (ids: string[]) => findings.some((f) => f.ruleId && ids.includes(f.ruleId));
    const secretRules = [
      "supabase-service-key",
      "stripe-secret",
      "stripe-test",
      "ai-api-key",
      "cloud-key",
      "private-key",
      "vcs-token",
      "bot-token",
      "db-url",
      "generic-secret",
      "public-env-secret",
    ];
    if (scan.stages.find((s) => s.id === "secrets")?.status === "done") {
      if (
        !has(secretRules) &&
        !scan.coverage.skipped.length &&
        !scan.coverage.truncated &&
        !scan.notChecked.some((c) => c.id === "too-large")
      )
        passed.unshift({ id: "secrets", text: PASSED.secrets });
      if (run.envServerSecret && !has(["env-not-ignored", "supabase-service-key", "public-env-secret"]))
        passed.push({ id: "envServer", text: PASSED.envServer });
      if (run.checked.has("env") && !has(["env-not-ignored"])) passed.push({ id: "env", text: PASSED.env });
      if (run.checked.has("rls") && !has(["supabase-rls-off", "supabase-rls-off-server"]))
        passed.push({ id: "rls", text: PASSED.rls });
      if (run.checked.has("firebase") && !has(["firebase-rules-open"]))
        passed.push({ id: "firebase", text: PASSED.firebase });
      if (run.checked.has("cors") && !has(["cors-credentials-any"])) passed.push({ id: "cors", text: PASSED.cors });
      if (run.checked.has("debug") && !has(["debug-on"])) passed.push({ id: "debug", text: PASSED.debug });
      if (run.checked.has("headers") && !has(["frame-headers-missing"]))
        passed.push({ id: "headers", text: PASSED.headers });
      if (run.checked.has("sourceMaps") && !has(["source-maps-public"]))
        passed.push({ id: "sourceMaps", text: PASSED.sourceMaps });
      if (run.checked.has("compose") && !has(["compose-default-password"]))
        passed.push({ id: "compose", text: PASSED.compose });
    }
    scan.passed = passed;
    for (const s of scan.stages)
      if (s.status === "failed")
        scan.notChecked.push({ id: `stage:${s.id}`, text: STAGE_FAILED[s.id], reason: s.reason ?? "ошибка" });
    scan.notChecked = uniqueBy(scan.notChecked, (c) => c.id);
    if (scan.mode !== "quick" && scan.stages.find((s) => s.id === "ai")?.status !== "skipped") {
      const code = auditablePaths(run.paths, scan.profile as Profile).filter(isAuditCode);
      scan.coverage.codeFiles = code.length;
      scan.coverage.codeRead = code.filter((p) => run.auditRead.has(p)).length;
      if (scan.mode === "full" && scan.coverage.codeRead < code.length)
        scan.notChecked.push({
          id: "ai-coverage",
          text: "Не весь поддерживаемый код проверен ИИ",
          reason: "Для части файлов нет подтверждённого аудита",
        });
    }
    if (scan.coverage.truncated)
      scan.notChecked.push({
        id: "truncated",
        text: "Не удалось прочитать часть папок проекта",
        reason: "нет доступа или слишком глубокая вложенность папок",
      });
    scan.counts = countFindings(findings, passed.length);
    this.progress(run, true);
  }

  // ---------- helpers ----------

  private addFinding(run: Run, f: Finding): void {
    run.scan.findings.push(f);
    this.progress(run);
  }

  /** What the progress shows: no finding a verifier may still take back. */
  private shownFindings(run: Run): Finding[] {
    return [...run.scan.findings, ...run.early].filter((f) => !f.needsVerify && !run.awaiting.has(f));
  }

  /**
   * File tiles with the problems drawn over them, from the findings as they are now: a finding the
   * verifier rejected or made minor takes its colour with it.
   */
  private tilesWithFindings(run: Run, shown: Finding[]): string[] {
    const marks = new Map<number, "c" | "m">();
    for (const f of shown)
      for (const l of f.locations) {
        const tile = run.tileOf.get(l.file);
        if (tile === undefined) continue;
        if (f.severity === "critical") marks.set(tile, "c");
        else if (!marks.has(tile)) marks.set(tile, "m");
      }
    return run.tiles.map((s, i) => marks.get(i) ?? s);
  }

  private fractions = new Map<string, Partial<Record<StageId, number>>>();

  private setFraction(run: Run, stage: StageId, fraction: number): void {
    const map = this.fractions.get(run.scan.id) ?? {};
    map[stage] = Math.max(map[stage] ?? 0, Math.min(1, fraction));
    this.fractions.set(run.scan.id, map);
    this.progress(run);
  }

  private percent(run: Run): number {
    const fr = this.fractions.get(run.scan.id) ?? {};
    let total = 0,
      sum = 0;
    for (const s of run.scan.stages) {
      if (s.status === "skipped") continue;
      const w = WEIGHTS[s.id];
      total += w;
      sum += w * (s.status === "done" || s.status === "failed" ? 1 : s.status === "running" ? (fr[s.id] ?? 0) : 0);
    }
    return Math.min(99, Math.floor((100 * sum) / Math.max(1, total)));
  }

  /** At most 10 progress events a second. */
  private progress(run: Run, force = false): void {
    const now = Date.now();
    if (!force && now - run.lastPost < 100) {
      if (!run.postTimer) {
        run.postTimer = true;
        setTimeout(() => {
          run.postTimer = false;
          this.progress(run, true);
        }, 110);
      }
      return;
    }
    run.lastPost = now;
    const scan = run.scan;
    scan.percent = Math.max(scan.percent, this.percent(run));
    const t = this.host.now();
    const visible = this.shownFindings(run);
    const tiles = this.tilesWithFindings(run, visible)
      .map((s, i) => ((run.pulse.get(i) ?? 0) > t && (s === "d" || s === "w") ? "s" : s))
      .join("");
    const steps = STEPS.filter((s) => !(scan.mode === "quick" && s.id === "ai")).map((step) => {
      const stages = scan.stages.filter((s) => step.stages.includes(s.id));
      const status = stages.every((s) => s.status === "done" || s.status === "skipped")
        ? "done"
        : stages.some((s) => s.status === "failed")
          ? "failed"
          : stages.some((s) => s.status === "running")
            ? "running"
            : "wait";
      return { id: step.id, label: step.label, status, reason: stages.find((s) => s.reason)?.reason };
    });
    const current = steps.find((s) => s.status === "running") ?? steps.find((s) => s.status === "wait");
    void this.host.post("scan.progress", {
      scanId: scan.id,
      projectName: scan.projectName,
      mode: scan.mode,
      percent: scan.percent,
      stepText: current?.label ?? "Собираем отчёт",
      steps,
      tiles,
      ai: {
        // A slot per session in a stable order; null is a free agent. Before the AI step starts the
        // slots are empty too, so the block has its final height from the first frame.
        lanes: Array.from({ length: run.laneCount }, (_, i) => {
          const agent = run.laneIds[i] ? run.agents.get(run.laneIds[i]) : undefined;
          return agent ? { role: agent.role, task: agent.task, action: agent.action, kind: agent.kind } : null;
        }),
        feed: run.feed.slice(-6).map((f) => ({ role: f.role, text: f.text, kind: f.kind, at: f.at })),
        phase: run.aiPhase,
      },
      counts: {
        critical: visible.filter((f) => f.severity === "critical").length,
        minor: visible.filter((f) => f.severity === "minor").length,
      },
    });
  }

  private historyItem(scan: Scan): HistoryItem {
    return {
      scanId: scan.id,
      projectPath: scan.projectPath,
      projectName: scan.projectName,
      mode: scan.mode,
      status: scan.status,
      startedAt: scan.startedAt,
      finishedAt: scan.finishedAt,
      counts: scan.counts,
    };
  }

  private addHistory(scan: Scan): Promise<void> {
    return this.historyWrites.run(() => this.writeHistory(scan));
  }

  private async writeHistory(scan: Scan): Promise<void> {
    const key = historyKey(scan.projectPath);
    const list = ((await this.host.storage.get<HistoryItem[]>(key)) ?? []).filter((h) => h.scanId !== scan.id);
    list.unshift(this.historyItem(scan));
    for (const old of list.splice(MAX_HISTORY)) await this.reports.delete(old.scanId).catch(() => undefined);
    await this.host.storage.set(key, list);
  }

  private async save(scan: Scan): Promise<void> {
    if (this.unsaved?.id === scan.id) this.unsaved = null;
    scan.savedAt = this.host.now();
    try {
      await this.reports.set(scan);
    } catch (error) {
      if (!/plugin storage is larger/i.test(String(error))) throw error;
      // A report larger than the total quota cannot fit even in an empty archive.
      if (JSON.stringify(scan).length >= 10 * 1024 * 1024) throw error;
      const removed = await this.historyWrites.run(async () => {
        const oldest = (await this.history())
          .filter((h) => h.scanId !== scan.id && !this.runs.has(h.scanId))
          .sort((a, b) => (a.finishedAt ?? 0) - (b.finishedAt ?? 0))[0];
        if (!oldest) return false;
        await this.reports.delete(oldest.scanId);
        const key = historyKey(oldest.projectPath);
        const list = (await this.host.storage.get<HistoryItem[]>(key)) ?? [];
        await this.host.storage.set(
          key,
          list.filter((h) => h.scanId !== oldest.scanId),
        );
        return true;
      });
      if (!removed) throw error;
      await this.reports.set(scan);
    }
  }

  private async mustGet(scanId: string): Promise<Scan> {
    const scan = await this.get(scanId);
    if (!scan) throw new Error("Проверка не найдена");
    return scan;
  }
}

export function findingOf(scan: Scan, findingId: string): Finding {
  const f = scan.findings.find((x) => x.id === findingId);
  if (!f) throw new Error("Находка не найдена");
  return f;
}

/** A chunk QuickJS checks well within its 2 s limit for synchronous code. */
const CHUNK_CHARS = 256 * 1024;
const CHUNK_OVERLAP = 512;

/**
 * Large files (bundles, dumps) are checked in chunks with a pause between them. A chunk keeps
 * its real line numbers: the lines before it are replaced by empty ones.
 */
export async function scanInChunks(file: SourceFile, ctx: RuleContext): Promise<ReturnType<typeof scanFile>> {
  if (file.text.length <= CHUNK_CHARS) return scanFile(file, ctx);
  const merged: ReturnType<typeof scanFile> = {
    findings: [],
    hints: [],
    clientTables: [],
    checked: [],
    envServerSecret: false,
  };
  let start = 0,
    linesBefore = 0,
    hardCut = false;
  while (start < file.text.length) {
    let end = Math.min(file.text.length, start + CHUNK_CHARS);
    const newline = file.text.lastIndexOf("\n", end - 1);
    const cutAtLine = end < file.text.length && newline >= start;
    if (cutAtLine) end = newline + 1;
    // A long line cut in the middle: the next chunk repeats its tail so a secret on the border
    // is still whole. That tail has no line breaks, so line numbers stay right.
    const from = hardCut ? Math.max(0, start - CHUNK_OVERLAP) : start;
    hardCut = end < file.text.length && !cutAtLine;
    const piece = file.text.slice(from, end);
    const part = scanFile({ ...file, text: "\n".repeat(linesBefore) + piece }, ctx);
    merged.findings.push(...part.findings);
    merged.hints.push(...part.hints);
    merged.clientTables.push(...part.clientTables);
    merged.checked.push(...part.checked);
    merged.envServerSecret = merged.envServerSecret || part.envServerSecret;
    for (let i = start; i < end; i++) if (file.text.charCodeAt(i) === 10) linesBefore++;
    start = end;
    await yieldNow();
  }
  merged.clientTables = [...new Set(merged.clientTables)];
  merged.checked = [...new Set(merged.checked)];
  return merged;
}

const STAGE_FAILED: Record<StageId, string> = {
  snapshot: "Не удалось получить список файлов",
  profile: "Не удалось понять, на чём сделан проект",
  secrets: "Не проверили ключи и пароли",
  deps_config: "Не проверили библиотеки и настройки",
  ai: "ИИ не закончил проверку",
  report: "Отчёт собран не до конца",
};

/** The agent repeated itself or went quiet: worth another try on a smaller area. */
function isStuck(error: unknown): boolean {
  return error instanceof Looped || /did nothing/i.test(String((error as Error)?.message ?? error));
}

/**
 * Why a task failed, as far as a retry is concerned. `service`: the model service or the agent
 * process, not the task: the same task later may pass. `too_big`: the prompt did not fit the
 * model's context, which also happens when Koda could not load the model's limits and fell back to
 * a small one. Anything else is the task's own failure.
 */
export function failureKind(error: unknown): "service" | "too_big" | "task" {
  const s = String((error as Error)?.message ?? error);
  if (/context limit exceeded|context length|maximum context|too many tokens|prompt is too long/i.test(s))
    return "too_big";
  if (
    /ECONNREFUSED|ECONNRESET|ETIMEDOUT|ENOTFOUND|EAI_AGAIN|EPIPE|fetch failed|socket hang up|connection error|network error|"session\/new" timed out|session reset failed|\b(?:429|502|503|504)\b|overloaded|rate.?limit|temporarily unavailable/i.test(
      s,
    )
  )
    return "service";
  return "task";
}

/**
 * Files the auditors read. Migrations are history of the schema, not code a visitor reaches; they
 * matter only where the access rules of the database live in them (Supabase).
 */
export function auditablePaths(paths: string[], profile: Pick<Profile, "services"> | null | undefined): string[] {
  if (profile?.services?.includes("Supabase")) return paths;
  return paths.filter((p) => !/(^|\/)(migrations?|migrations-[\w-]+|db\/migrate)\//i.test(p));
}

/**
 * A vulnerable library as a candidate for the verifier: the files that import it are the code.
 * A library no project file imports is pulled in by another one; the verifier then looks for the
 * setting or the call through which the project reaches the weak spot.
 */
function dependencyCandidate(f: Finding, files: string[]): Candidate {
  const dep = f.dependency!;
  if (!files.length)
    return {
      category: "dependency",
      title: `Уязвимость в ${dep.name} ${dep.version}: использует ли проект уязвимое место`,
      file: dep.file,
      startLine: 1,
      endLine: 1,
      attacker: f.attacker,
      attack:
        `Уязвимости библиотеки: ${f.dev.attack ?? f.dev.summary} Ни один файл проекта её не импортирует: скорее ` +
        `всего, её подключает другая библиотека. Найди в коде настройки и вызовы, через которые проект доходит до уязвимого места ` +
        `(например, включённую настройку фреймворка или функцию, которая передаёт ей ввод). Не читай lock-файл целиком.`,
      impact: f.impact,
      confidence: "medium",
    };
  return {
    category: "dependency",
    title: `Уязвимость в ${dep.name} ${dep.version}: использует ли проект уязвимое место`,
    file: files[0],
    startLine: 1,
    endLine: 1,
    related: files.slice(1).map((file) => ({ file, role: `тоже импортирует ${dep.name}` })),
    attacker: f.attacker,
    attack: `Уязвимости библиотеки: ${f.dev.attack ?? f.dev.summary}`,
    impact: f.impact,
    confidence: "medium",
  };
}

/** What the grouping step sees of a finding: enough to tell one cause from another, nothing more. */
function groupView(f: Finding) {
  return {
    id: f.id,
    category: f.category,
    severity: f.severity,
    verdict: f.verdict,
    impact: f.impact,
    attacker: f.attacker,
    title: f.human.title,
    where: f.locations.map((l) => `${l.file}:${l.startLine}`).slice(0, 3),
    attack: clip(f.dev.attack ?? f.dev.summary, 240),
    path: uniqueTrace(f.evidence.trace)
      .slice(0, 5)
      .map((t) => `${t.file}:${t.line}`),
  };
}

interface Alignment {
  ids?: string[];
  critical?: boolean;
  reason?: string;
}

/**
 * One attack on the same conditions gets one severity: verifiers judge findings one by one, and on a
 * real check the same password guessing came out critical for one login and minor for another.
 * Only confirmed findings change, and only to a severity their harm allows.
 */
export function alignSeverity(findings: Finding[], a: Alignment): void {
  if (typeof a.critical !== "boolean") return;
  const members = [...new Set(a.ids ?? [])]
    .map((id) => findings.find((f) => f.id === id))
    .filter((f): f is Finding => !!f && f.verdict === "confirmed");
  if (members.length < 2 || new Set(members.map((f) => f.severity)).size < 2) return;
  const reason = a.reason?.trim() ? sentence(a.reason) : "";
  for (const f of members) {
    if (a.critical) {
      // A second look that doubted the attack outweighs a group's guess.
      if (severityFor(f.impact, f.attacker) !== "critical" || f.dev.downgrade?.kind === "doubted") continue;
      f.severity = "critical";
      if (f.dev.downgrade?.kind === "not_critical") delete f.dev.downgrade;
    } else if (f.severity === "critical" && !keepsCritical(f.impact, f.attacker)) {
      f.severity = "minor";
      f.dev.downgrade = { kind: "not_critical", reason: reason || notCriticalReason(null) };
    }
  }
}

/** Two verifiers disagree about a critical finding: it goes to «Стоит проверить вручную». */
function doubt(f: Finding, reason: string | undefined): void {
  f.verdict = "uncertain";
  f.severity = "minor";
  f.dev.downgrade = {
    kind: "doubted",
    reason: reason?.trim() ? sentence(reason) : "Повторная проверка не подтвердила атаку.",
  };
}

/** The attack works, but with preconditions or a small gain: confirmed, not critical. */
function soften(f: Finding, verdict: Verdict): void {
  f.severity = "minor";
  f.dev.downgrade = { kind: "not_critical", reason: notCriticalReason(verdict) };
}

/**
 * Pairs of findings whose attack paths pass through two or more of the same places: a hint for the
 * grouping step, which decides itself whether the cause is one.
 */
function sharedPlaces(findings: Finding[]): string[][] {
  const places = findings.map((f) =>
    uniqueTrace([
      ...f.locations.map((l) => ({ file: l.file, line: l.startLine })),
      ...f.evidence.trace.map((t) => ({ file: t.file, line: t.line })),
    ]).filter((p) => p.line > 0),
  );
  const out: string[][] = [];
  for (let i = 0; i < findings.length; i++)
    for (let j = i + 1; j < findings.length; j++) {
      const common = places[i].filter((a) =>
        places[j].some((b) => b.file === a.file && Math.abs(b.line - a.line) <= 3),
      );
      if (common.length >= 2) out.push([findings[i].id, findings[j].id]);
    }
  return out.slice(0, 20);
}

/**
 * One cause seen from several places: the places join the finding that speaks for the group, and the
 * rest are returned to be dropped. A confirmed finding speaks before a doubted one of the same severity:
 * on a real check a doubted «anyone» finding took «confirmed» from an «any user» one, and the
 * alignment then made it critical with the second look's doubt still on it.
 */
export function mergeGroup(members: Finding[]): Finding[] {
  const [main, ...rest] = [...members].sort(
    (a, b) =>
      Number(a.severity !== "critical") - Number(b.severity !== "critical") ||
      Number(a.verdict !== "confirmed") - Number(b.verdict !== "confirmed") ||
      compareFindings(a, b),
  );
  for (const dup of rest) {
    for (const l of dup.locations)
      if (!main.locations.some((x) => x.file === l.file && x.startLine === l.startLine)) main.locations.push(l);
    main.evidence.trace = uniqueTrace([...main.evidence.trace, ...dup.evidence.trace]).slice(0, 12);
  }
  return rest;
}

const clip = (text: string | undefined, max: number) =>
  !text ? "" : text.length > max ? `${text.slice(0, max - 1).trimEnd()}…` : text;

function taskOutcome(error: unknown): TaskStat["outcome"] {
  if (error instanceof Cancelled) return "cancelled";
  if (error instanceof Looped) return "looped";
  if (/did nothing/i.test(String((error as Error)?.message ?? error))) return "stalled";
  if (/tool calls/i.test(String((error as Error)?.message ?? error))) return "budget";
  return "failed";
}

/**
 * Candidates that go on to a verifier. Low confidence never does (the auditor itself doubts it),
 * nor «other» without high confidence: they were most of what the verifiers threw away.
 */
export function worthVerifying(c: Candidate): boolean {
  if (c.confidence === "low") return false;
  if (c.category === "other" && c.confidence !== "high") return false;
  return true;
}

/** The faster model from the settings, by id or by name, if Koda offers it and it is another one. */
export function draftModelOf(
  settings: { draftModel?: string },
  models: Array<{ modelId: string; name: string }>,
  modelId: string | null,
): string | null {
  const wanted = settings.draftModel?.trim().toLowerCase();
  if (!wanted) return null;
  const found = models.find((m) => m.modelId.toLowerCase() === wanted || m.name.toLowerCase() === wanted);
  return found && found.modelId !== modelId ? found.modelId : null;
}

export function humanError(error: unknown): string {
  const s = String((error as Error)?.message ?? error);
  if (/unknown project/i.test(s)) return "проект закрыт в Koda";
  // Before «timed out» and «auth»: a session that did not start and a lost connection are not the task's time.
  const kind = failureKind(error);
  if (kind === "too_big") return "код не поместился в контекст модели";
  if (kind === "service")
    return /session/i.test(s) ? "агент ИИ не запустился" : "сервис модели не отвечал";
  if (/auth|login|sign in/i.test(s)) return "нужен вход в аккаунт Koda";
  if (/timeout|timed out|time limit/i.test(s)) return "не хватило времени";
  if (/tool call/i.test(s)) return "ИИ упёрся в лимит действий";
  if (error instanceof Looped) return "ИИ ходил по кругу";
  if (/did nothing/i.test(s)) return "ИИ перестал отвечать";
  return s.slice(0, 120);
}

function uniqueBy<T>(list: T[], key: (x: T) => string): T[] {
  const seen = new Set<string>();
  return list.filter((x) => (seen.has(key(x)) ? false : (seen.add(key(x)), true)));
}

/** Without the cartographer every code file is grouped by folder (`planAreas` sizes them). */
export function fallbackMap(paths: string[], sizes?: Sizes): ProjectMap {
  return { entrypoints: [], dataStores: [], auth: {}, services: [], areas: planAreas({ areas: [] }, paths, sizes) };
}

function ruleAsCandidate(f: Finding): Candidate {
  return {
    category: f.category,
    title: f.human.title,
    file: f.locations[0].file,
    startLine: f.locations[0].startLine,
    endLine: f.locations[0].endLine,
    attacker: f.attacker,
    attack: f.dev.summary,
    impact: f.impact,
    confidence: "medium",
  };
}

/** The verifier's answer for a rule finding: confirmed → label by the table, rejected → hidden. */
function applyRuleVerdict(f: Finding, v: Verdict, scan: Scan): void {
  // A library stays in the report either way: only how urgent it is depends on the verdict.
  if (f.dependency) {
    f.needsVerify = false;
    f.dev.outsideProject = v.outsideProject;
    if (v.verdict === "rejected") {
      f.severity = "minor";
      f.impact = "info";
      f.human.risk = `${f.human.risk} Проект не использует уязвимое место, поэтому обновить её можно в плановом порядке.`;
    } else if (v.verdict === "confirmed") f.verdict = "confirmed";
    return;
  }
  if (v.verdict === "rejected") {
    scan.findings = scan.findings.filter((x) => x !== f);
    scan.rejected.push({ category: f.category, file: f.locations[0].file, reason: v.reason?.slice(0, 200) ?? "" });
    return;
  }
  f.dev.outsideProject = v.outsideProject;
  if (v.verdict === "confirmed") {
    f.verdict = "confirmed";
    f.impact = v.impact;
    f.attacker = v.attacker;
    f.severity = severityFor(v.impact, v.attacker) ?? "minor";
    f.needsVerify = false;
  } else f.needsVerify = false;
}

/**
 * Masks every secret shape the rules look for in agent output: the prompt tells the model never to
 * quote a secret, but a model can break that rule.
 */
export function scrubSecrets(value: unknown): unknown {
  return JSON.parse(maskSecrets(JSON.stringify(value ?? null)));
}

function maskSecrets(text: string): string {
  return text.replace(SECRET_SHAPES, SECRET_MASK).replace(URL_PASSWORD, `$1${SECRET_MASK}@`);
}

const SECRET_MASK = "‹секрет скрыт›";
// Works on JSON text: a key block keeps to one string (`\\.` is an escape, `"` ends the string),
// and no shape eats a backslash, so the masked text stays valid JSON.
const SECRET_SHAPES = new RegExp(
  [
    /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/,
    /\bsk_test_[A-Za-z0-9]{20,}/,
    /\bsk-ant-[A-Za-z0-9_-]{20,}/,
    /\bsk-or-v1-[a-f0-9]{40,}/,
    /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}/,
    /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/,
    /\bgh[pousr]_[A-Za-z0-9]{36}/,
    /\bgithub_pat_[A-Za-z0-9_]{60,}/,
    /\bglpat-[A-Za-z0-9_-]{20,}/,
    /\bAKIA[0-9A-Z]{16}\b/,
    /\bAIza[0-9A-Za-z_-]{35}/,
    /\bsb_secret_[A-Za-z0-9_-]{20,}/,
    /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/,
    /-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----(?:[^"\\]|\\.)*?-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----/,
  ]
    .map((re) => re.source)
    .join("|"),
  "g",
);
const URL_PASSWORD = /(\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqp):\/\/[^\s:'"@/\\]+:)[^\s'"@/\\]+@/g;

/**
 * Resolves a file named in an agent's tool title to a project path. The agent CLI shortens long
 * titles: «...src/main/x/viewHost.ts» drops the start, «src//visualizationView.ts» the middle.
 */
export function resolveProjectPath(paths: string[], known: Map<string, unknown>, text: string): string | null {
  for (const raw of text.match(/[\w@./…-]+\.[\w]+/g) ?? []) {
    const token = raw.replace(/^(?:\.\.\.|…)\/?/, "").replace(/^\.\//, "");
    if (!token || token === "null" || token === "undefined") continue;
    if (known.has(token)) return token;
    let matches: string[];
    if (token.includes("//")) {
      const [head, tail] = token.split(/\/\/+/, 2);
      matches = paths.filter((p) => (head ? p.startsWith(`${head}/`) : true) && (p === tail || p.endsWith(`/${tail}`)));
    } else matches = paths.filter((p) => p === token || p.endsWith(`/${token}`));
    if (matches.length === 1) return matches[0];
    // An absolute path: the project file is its longest tail that the project has.
    if (!matches.length && token.startsWith("/")) {
      const tails = paths.filter((p) => token.endsWith(`/${p}`));
      if (tails.length) return tails.sort((a, b) => b.length - a.length)[0];
    }
    // Several files share the tail: the shortest one is the likeliest for an elided start.
    if (matches.length > 1 && /^(?:\.\.\.|…)/.test(raw)) return matches.sort((a, b) => a.length - b.length)[0];
  }
  return null;
}

/** A shortened title path for display when it is not in the project list. */
function displayPath(title: string): string {
  const token = title.match(/[\w@./…-]+\.[\w]+/)?.[0] ?? "";
  if (!token || /^(null|undefined)$/i.test(token)) return "";
  return token.replace(/^(?:\.\.\.|…)\/?/, "…/").replace(/\/\/+/, "/…/");
}

/**
 * Titles the agent CLI gives its tools when a call has nothing more specific to show: English
 * display names that would otherwise reach the journal as they are («Complete step», «Shell»).
 * Keys are lowercased without spaces.
 */
const TOOL_TITLES: Record<string, { text: string; kind: AgentNow["kind"] }> = {
  completestep: { text: "Передаёт результат", kind: "write" },
  shell: { text: "Запускает команду", kind: "other" },
  readfile: { text: "Читает файл", kind: "read" },
  readmanyfiles: { text: "Читает файлы", kind: "read" },
  readfolder: { text: "Смотрит папку", kind: "search" },
  findfiles: { text: "Ищет файлы", kind: "search" },
  searchtext: { text: "Ищет по проекту", kind: "search" },
  docssearch: { text: "Ищет в документации", kind: "search" },
  serperwebsearch: { text: "Ищет в интернете", kind: "search" },
  webfetch: { text: "Открывает ссылку из проекта", kind: "other" },
  updateplan: { text: "Составляет план", kind: "think" },
  activateskill: { text: "Подключает навык", kind: "other" },
  savememory: { text: "Делает заметку", kind: "write" },
  subagent: { text: "Поручает часть работы помощнику", kind: "other" },
  computeruse: { text: "Работает с экраном", kind: "other" },
  edit: { text: "Правит файл", kind: "write" },
  writefile: { text: "Записывает файл", kind: "write" },
};
const toolTitle = (title: string) => TOOL_TITLES[title.toLowerCase().replace(/[\s_]+/g, "")];

/**
 * The part of a file a read asks for, from the tool input («offset/limit», «start_line/end_line») or,
 * as the Koda CLI gives it, from the read's location: its file and first line («line»). Null for a
 * whole-file read or an input the host did not give. The input may be cut short.
 */
export function readRange(input: string | undefined): string | null {
  if (!input) return null;
  const parts: string[] = [];
  for (const m of input.matchAll(
    /"(offset|limit|start_?line|end_?line|line_?start|line_?end|from|to|line)"\s*:\s*(\d+)/gi,
  ))
    parts.push(`${m[1].toLowerCase()}=${m[2]}`);
  return parts.length ? parts.sort().join(",") : null;
}

/** An agent action in plain words; secrets that could sit in a title are masked. */
export function describeActivity(
  activity: { kind: string; text: string | null; tool: string | null },
  path: string | null,
): { text: string; kind: AgentNow["kind"]; specific: boolean } {
  const clean = (t: string) =>
    maskSecrets(t)
      .replace(/\b(?:null|undefined)\b/g, "")
      .replace(/\s+/g, " ")
      .trim()
      .slice(0, 140);
  if (activity.kind === "thought") return { text: "Обдумывает, что проверить дальше", kind: "think", specific: false };
  if (activity.kind === "text") return { text: "Записывает вывод", kind: "write", specific: false };
  const title = clean(activity.text ?? "");
  switch (activity.tool) {
    case "read": {
      const file = path ?? displayPath(title);
      return file
        ? { text: `Читает ${file}`, kind: "read", specific: true }
        : { text: "Читает файл", kind: "read", specific: false };
    }
    case "search": {
      const query = title.replace(/^(?:search|grep|find|glob|rg|list|ls)\b\s*/i, "").replace(/^["'«]|["'»]$/g, "");
      // A bare tool name («SearchText») is not a query.
      const named = query && toolTitle(query);
      if (named) return { ...named, specific: false };
      return query
        ? { text: `Ищет «${query}»`, kind: "search", specific: true }
        : { text: "Ищет по проекту", kind: "search", specific: false };
    }
    case "fetch":
      return { text: "Открывает ссылку из проекта", kind: "other", specific: true };
    case "think":
      return { text: "Обдумывает, что проверить дальше", kind: "think", specific: false };
    default: {
      const named = title && toolTitle(title);
      if (named) return { ...named, specific: false };
      return title
        ? { text: title, kind: "other", specific: true }
        : { text: "Работает с проектом", kind: "other", specific: false };
    }
  }
}
