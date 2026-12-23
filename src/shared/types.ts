/** Data model of the Security check plugin. */

export type Severity = "critical" | "minor";
export type FindingStatus = "open" | "fixing" | "not_fixed" | "needs_you" | "fixed" | "dismissed";
export type Impact =
  "code_exec" | "account_takeover" | "data_leak" | "data_change" | "money" | "service_abuse" | "info" | "dos";
export type Attacker = "anyone" | "any_user" | "admin_only" | "local";
/** quick: rules and libraries; standard: plus AI on the riskiest code; full: AI reads all the code. */
export type Mode = "quick" | "standard" | "full";
/** What the project is: who can reach its code decides how bad a weak spot is. */
export type ProjectKind = "web" | "desktop" | "mobile" | "bot" | "cli" | "library";
export type StageId = "snapshot" | "profile" | "secrets" | "deps_config" | "ai" | "report";
export type StageStatus = "wait" | "running" | "done" | "skipped" | "failed";
export type ScanStatus = "running" | "done" | "partial" | "cancelled" | "interrupted" | "failed";

export interface Location {
  file: string;
  startLine: number;
  endLine: number;
  label?: string;
  fileHash?: string;
}

export interface HumanText {
  title: string;
  where: string;
  risk: string;
  aiWillDo: string;
  manualSteps: Array<{ id: string; text: string; done: boolean }>;
}

export interface DevText {
  summary: string;
  attack?: string;
  cwe?: string;
  references: string[];
  fixGuide: string;
  outsideProject?: string;
  /**
   * Why the finding is less serious than its harm suggests: the verifier found the attack not
   * critical, or a second look did not confirm it. A field of its own, so the texts step keeps it.
   */
  downgrade?: { kind: "not_critical" | "doubted"; reason: string };
}

export interface Finding {
  id: string;
  fingerprint: string;
  source: "rule" | "ai";
  ruleId: string | null;
  category: string;
  severity: Severity;
  verdict: "rule" | "confirmed" | "uncertain";
  impact: Impact;
  attacker: Attacker;
  status: FindingStatus;
  locations: Location[];
  evidence: { excerpt: string; trace: Array<{ file: string; line: number; note: string }> };
  human: HumanText;
  dev: DevText;
  dependency?: {
    ecosystem: string;
    name: string;
    version: string;
    fixedIn: string | null;
    vulnIds: string[];
    dev: boolean;
    file: string;
    files?: string[];
  };
  fix?: { sessionId: string | null; attempts: number; lastRecheckAt: number; lastReason?: string };
  /** Secret fingerprint (FNV-1a of the value), used by recheck; the value itself is never stored. */
  secretHash?: string;
  /** Rule findings that the AI verifier must confirm before they are shown. */
  needsVerify?: boolean;
  dismissed?: { reason: string; at: number };
}

export interface Profile {
  name: string;
  label: string;
  frameworks: string[];
  services: string[];
  languages: string[];
  /** Folders that contain a package manifest; "" is the root. */
  packageDirs: string[];
  /** Client-side bundle tools: everything under src/ goes to the browser. */
  spa: boolean;
  next: boolean;
  /** Older reports lack it. */
  kind?: ProjectKind;
}

export interface CheckLine {
  id: string;
  text: string;
  reason?: string;
}

export interface Stage {
  id: StageId;
  status: StageStatus;
  reason?: string;
  startedAt?: number;
  finishedAt?: number;
}

/** What one AI task cost: where the time and the tokens of a check go. */
export interface TaskStat {
  kind: "map" | "audit" | "verify" | "group" | "texts";
  label: string;
  ms: number;
  /** Input tokens of all its model requests. */
  tokens: number;
  prompts: number;
  outcome: "ok" | "stalled" | "looped" | "budget" | "failed" | "cancelled";
}

export interface Scan {
  id: string;
  projectPath: string;
  projectName: string;
  mode: Mode;
  status: ScanStatus;
  startedAt: number;
  finishedAt: number | null;
  pluginVersion: string;
  modelId: string | null;
  stages: Stage[];
  profile: Profile | null;
  coverage: {
    filesListed: number;
    filesScanned: number;
    truncated: boolean;
    skipped: string[];
    /** Full check: project code files for the auditors, and how many of them the AI read. */
    codeFiles?: number;
    codeRead?: number;
  };
  counts: { critical: number; minor: number; passed: number; dismissed: number };
  findings: Finding[];
  passed: CheckLine[];
  notChecked: CheckLine[];
  rejected: Array<{ category: string; file: string; reason: string }>;
  usage: { promptTokens: number; agentPrompts: number; tasks?: TaskStat[] };
  percent: number;
  /** AI areas that finished, for scan.resume. */
  doneAreas?: string[];
  /**
   * AI work a resume picks up: the map the areas came from (drawn again, its area ids would not
   * match `doneAreas`) and the candidates still waiting for a verifier. Dropped when the AI stage ends.
   */
  auditedPaths?: string[];
  aiState?: { map: unknown; pending: Array<{ id: string; candidate: unknown }> };
  /** When the scan was last saved: a recent one left running resumes by itself after a reload. */
  savedAt?: number;
  /** How many times it resumed by itself, so a scan that keeps failing stops trying. */
  autoResumes?: number;
}

export interface HistoryItem {
  scanId: string;
  projectPath: string;
  projectName: string;
  mode: Mode;
  status: ScanStatus;
  /** Older history entries may lack it. */
  startedAt?: number;
  finishedAt: number | null;
  counts: Scan["counts"];
}

/** A file read from the project; text stays in memory only while rules run. */
export interface SourceFile {
  path: string;
  text: string;
  hash: string | null;
  /** Listed by listFiles, i.e. tracked or not ignored by git. */
  inGit: boolean;
}

export interface Dependency {
  ecosystem: string;
  name: string;
  version: string;
  dev: boolean;
  direct: boolean;
  /** The lockfile tells the project's own dependencies from the ones other packages pull in. */
  directKnown?: boolean;
  file: string;
  files?: string[];
}
