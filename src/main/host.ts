/**
 * The slice of the plugin context the services need. main.ts adapts `ctx` to it;
 * tests pass a fake. Keeping it narrow makes the pipeline testable outside QuickJS.
 */
export interface AgentEvent {
  sessionId: string;
  type: "progress" | "activity" | "usage";
  text?: string;
  activity?: {
    kind: string;
    text: string;
    tool: string | null;
    status: string;
    detail?: string;
    /** Tool input as short JSON, when the host gives it. */
    input?: string;
  };
  usage?: { promptTokens: number };
}

export interface Host {
  version: string;
  projects(): Promise<Array<{ path: string; name: string }>>;
  listFiles(
    projectPath: string,
    cursor?: string,
    /** `all: true`: every file git would publish, of any count and size. */
    options?: { all?: boolean },
  ): Promise<{
    files: Array<{ path: string; size: number; modifiedAt: number }>;
    nextCursor: string | null;
    truncated: boolean;
    gitFiltered?: boolean;
  }>;
  readText(projectPath: string, path: string): Promise<{ text: string; hash: string | null }>;
  /** Up to 5 MB; throws when missing. */
  readFile(projectPath: string, path: string): Promise<string>;
  fetch(
    url: string,
    init?: { method?: "GET" | "POST"; headers?: Record<string, string>; body?: string; timeoutMs?: number },
  ): Promise<{
    status: number;
    body: string;
  }>;
  agent: {
    /** `model` null: the model Koda uses by default in this project. */
    open(sessionId: string, projectPath: string, model?: string | null): Promise<void>;
    prompt(request: {
      sessionId: string;
      prompt: string;
      preamble?: string;
      outputSchema?: Record<string, unknown>;
      /** null: no limit (the loop guard in the scanner stops an agent going in circles). */
      maxToolCalls?: number | null;
      /** null: no overall limit, only `idleTimeoutMs`. */
      timeoutMs?: number | null;
      idleTimeoutMs?: number;
    }): Promise<{ text: string; value: unknown }>;
    cancel(sessionId: string): Promise<void>;
    /** A clean context in the same agent process; undefined on Koda without `resetSession`. */
    reset?: (sessionId: string) => Promise<void>;
    close(sessionId: string): Promise<void>;
    models(
      projectPath: string | null,
    ): Promise<{ currentModelId: string; models: Array<{ modelId: string; name: string }> }>;
    onEvent(listener: (event: AgentEvent) => void): void;
  };
  chat: {
    /** `ctx.chat.open`; undefined on Koda versions that do not have it. */
    open?: (options: {
      projectPath: string;
      title?: string;
      draft?: string;
      context?: string;
      send?: boolean;
      openPane?: string;
    }) => Promise<{ sessionId: string; sent: boolean }>;
    insert(text: string, sessionId?: string): Promise<void>;
    setContext(sessionId: string, text: string): Promise<void>;
    session(sessionId: string): Promise<{ projectPath: string; toolsAvailable: boolean }>;
  };
  storage: {
    get<T>(key: string): Promise<T | null>;
    set(key: string, value: unknown): Promise<void>;
    delete(key: string): Promise<void>;
  };
  post(event: string, data?: unknown): Promise<void>;
  notify(title: string, body?: string): Promise<void>;
  /** `draftModel`: id or name of a faster model for the map and the texts; empty for the chosen one. */
  settings(): Promise<{ checkLibraries: boolean; aiWorkers: number; draftModel?: string }>;
  log(level: "info" | "warn" | "error", ...args: unknown[]): void;
  now(): number;
}
