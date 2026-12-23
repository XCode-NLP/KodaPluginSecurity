/**
 * Deterministic rules: secrets, configs and hints for the AI auditors.
 * Pure functions over file texts; they run inside QuickJS and in tests.
 */
import { isClientFile, isTestFile } from "./profile";
import { FIX_GUIDES, TEMPLATES, fill } from "./texts";
import type { Attacker, Finding, Impact, Profile, Severity, SourceFile } from "./types";
import { basename, dirname, entropy, fnv1a, jwtPayload, lineAt, maskSecret, normalizeSnippet, redact } from "./util";

export const PUBLIC_ENV_PREFIX = /^(NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_|GATSBY_)/;
const PLACEHOLDER =
  /x{4,}|your[-_ ]?(?:key|token|secret|password)|example|change[-_ ]?(?:me|this|it)|in[-_]production|placeholder|dummy|<[^>]*>|\*{4,}|(.)\1{7,}|^fake|^test|replace|insert|todo|\$\{|^process\.env/i;
/** A password in a documentation URL like `amqp://user:pass@host`: a word, not a value. */
const PLACEHOLDER_WORD =
  /^(?:pass(?:word)?|passwd|pwd|secret|user(?:name)?|login|token|key|admin|root|guest|default|demo)$/i;

export interface RuleContext {
  profile: Profile;
  /** Approximate .gitignore check for files listFiles does not show (.env*). */
  isIgnored: (path: string) => boolean;
  mode: "quick" | "standard" | "full";
}

export interface Hint {
  file: string;
  line: number;
  pattern: string;
}

export interface FileResult {
  findings: Finding[];
  hints: Hint[];
  /** Supabase tables the browser code reads with `.from("table")`. */
  clientTables: string[];
  /** Rule groups that ran on this file, to build «В порядке». */
  checked: string[];
  /** An ignored .env holds a server secret: good practice to show in «В порядке». */
  envServerSecret?: boolean;
}

export interface RuleFindingInput {
  ruleId: string;
  category: string;
  severity: Severity;
  impact: Impact;
  attacker?: Attacker;
  file: string;
  line: number;
  text?: string;
  vars?: Record<string, string | number>;
  secret?: string;
  needsVerify?: boolean;
  label?: string;
  hash?: string | null;
  snippet?: string;
  summary?: string;
}

/** Builds a Finding from a rule template; secrets are redacted before anything is stored. */
export function ruleFinding(input: RuleFindingInput): Finding {
  const t = TEMPLATES[input.ruleId] ?? TEMPLATES["generic-secret"];
  const vars = { file: input.file, ...input.vars };
  const secrets = input.secret ? [input.secret] : [];
  // Source lines can contain adjacent credentials or a fragment of a multiline key.
  // Locations open the exact code locally without copying that code into reports and chats.
  const ex = input.secret ? "‹секрет скрыт›" : "";
  const snippetSource = input.snippet ?? (input.text ? (input.text.split("\n")[input.line - 1] ?? "") : input.file);
  const fingerprint = fnv1a(
    `${input.ruleId}|${input.file}|${normalizeSnippet(redact(snippetSource, secrets))}|${input.label ?? ""}`,
  );
  return {
    id: `f-${fingerprint}`,
    fingerprint,
    source: "rule",
    ruleId: input.ruleId,
    category: input.category,
    severity: input.severity,
    verdict: input.needsVerify ? "uncertain" : "rule",
    impact: input.impact,
    attacker: input.attacker ?? "anyone",
    status: "open",
    locations: [
      {
        file: input.file,
        startLine: input.line,
        endLine: input.line,
        label: input.label,
        fileHash: input.hash ?? undefined,
      },
    ],
    evidence: { excerpt: ex, trace: [] },
    human: {
      title: fill(t.title, vars),
      where: input.label ?? input.file,
      risk: fill(t.risk, vars),
      aiWillDo: fill(t.aiWillDo, vars),
      manualSteps: t.manualSteps.map((s, i) => ({ id: `s${i}`, text: fill(s, vars), done: false })),
    },
    dev: {
      summary:
        input.summary ??
        `${input.ruleId}: ${input.file}:${input.line}${input.secret ? `, значение ${maskSecret(input.secret)}` : ""}`,
      cwe: t.cwe,
      references: [],
      fixGuide: FIX_GUIDES[t.guide],
    },
    secretHash: input.secret ? fnv1a(input.secret) : undefined,
    needsVerify: input.needsVerify,
  };
}

type Exposure = "browser" | "git" | "none";

interface SecretHit {
  ruleId: string;
  value: string;
  index: number;
  /** Severity when the key is in git or in the browser. */
  severity: Severity;
  impact: Impact;
  needsVerify?: boolean;
  /** Severity override when the host is local (db-url). */
  local?: boolean;
}

const SECRET_PATTERNS: Array<{
  re: RegExp;
  keyword: string;
  hit: (m: RegExpExecArray, text: string) => SecretHit | null;
}> = [
  {
    re: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
    keyword: "eyJ",
    hit: (m) => {
      const payload = jwtPayload(m[0]);
      if (payload?.role !== "service_role") return null;
      return { ruleId: "supabase-service-key", value: m[0], index: m.index, severity: "critical", impact: "data_leak" };
    },
  },
  {
    re: /\bsb_secret_[A-Za-z0-9_-]{20,}/g,
    keyword: "sb_secret_",
    hit: (m) => ({
      ruleId: "supabase-service-key",
      value: m[0],
      index: m.index,
      severity: "critical",
      impact: "data_leak",
    }),
  },
  {
    re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}/g,
    keyword: "_live_",
    hit: (m) => ({ ruleId: "stripe-secret", value: m[0], index: m.index, severity: "critical", impact: "money" }),
  },
  {
    re: /\bsk_test_[A-Za-z0-9]{20,}/g,
    keyword: "sk_test_",
    hit: (m) => ({ ruleId: "stripe-test", value: m[0], index: m.index, severity: "minor", impact: "info" }),
  },
  {
    re: /\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-or-v1-[a-f0-9]{40,}|sk-(?:proj-)?[A-Za-z0-9_-]{32,})/g,
    keyword: "sk-",
    hit: (m) => ({ ruleId: "ai-api-key", value: m[0], index: m.index, severity: "critical", impact: "service_abuse" }),
  },
  {
    re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    keyword: "AIza",
    hit: (m, text) =>
      /gemini|generativ|GOOGLE_AI|GOOGLE_API_KEY|vertex/i.test(text.slice(Math.max(0, m.index - 120), m.index))
        ? { ruleId: "ai-api-key", value: m[0], index: m.index, severity: "critical", impact: "service_abuse" }
        : null,
  },
  {
    re: /\bAKIA[0-9A-Z]{16}\b/g,
    keyword: "AKIA",
    hit: (m) => ({ ruleId: "cloud-key", value: m[0], index: m.index, severity: "critical", impact: "money" }),
  },
  {
    re: /"private_key"\s*:\s*"(-----BEGIN[^"]{40,})"/g,
    keyword: "service_account",
    hit: (m, text) =>
      /"type"\s*:\s*"service_account"/.test(text)
        ? { ruleId: "cloud-key", value: m[1], index: m.index, severity: "critical", impact: "data_leak" }
        : null,
  },
  {
    re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----/g,
    keyword: "PRIVATE KEY",
    hit: (m, text) =>
      /"private_key"\s*:/.test(text.slice(Math.max(0, m.index - 40), m.index))
        ? null
        : {
            ruleId: "private-key",
            value: text.slice(m.index, m.index + 120),
            index: m.index,
            severity: "critical",
            impact: "account_takeover",
          },
  },
  {
    re: /\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{60,}|glpat-[A-Za-z0-9_-]{20,})/g,
    keyword: "_",
    hit: (m) => ({ ruleId: "vcs-token", value: m[0], index: m.index, severity: "critical", impact: "code_exec" }),
  },
  {
    re: /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g,
    keyword: ":",
    hit: (m, text) =>
      /bot|token|telegram/i.test(text.slice(Math.max(0, m.index - 100), m.index + 60))
        ? { ruleId: "bot-token", value: m[0], index: m.index, severity: "critical", impact: "account_takeover" }
        : null,
  },
  {
    re: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/([^\s:'"@/]+):([^\s'"@/]+)@([^\s'"/:?]+)/g,
    keyword: "://",
    hit: (m) => {
      const password = m[2],
        host = m[3];
      if (PLACEHOLDER.test(password) || PLACEHOLDER_WORD.test(password) || password.length < 4) return null;
      const local = /^(localhost|127\.0\.0\.1|0\.0\.0\.0|db|postgres|mysql|mongo|redis|host\.docker\.internal)$/i.test(
        host,
      );
      return {
        ruleId: "db-url",
        value: password,
        index: m.index,
        severity: local ? "minor" : "critical",
        impact: "data_leak",
        local,
      };
    },
  },
  {
    re: /(?:password|passwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key)["']?\s*[:=]\s*["']([^"'\s]{16,})["']/gi,
    keyword: "",
    hit: (m) => {
      const value = m[1];
      if (PLACEHOLDER.test(value) || entropy(value) < 3.5 || /^[a-z_.]+$/i.test(value)) return null;
      return {
        ruleId: "generic-secret",
        value,
        index: m.index,
        severity: "minor",
        impact: "data_leak",
        needsVerify: true,
      };
    },
  },
];

const ENV_FILE = /(^|\/)\.env(\.[\w.-]+)?$/;
const isEnvFile = (path: string) => ENV_FILE.test(path) && !/\.(example|sample|template|dist)$/i.test(path);

/** Runs secret rules on one file. */
export function scanSecrets(file: SourceFile, ctx: RuleContext): { findings: Finding[]; envServerSecret: boolean } {
  const findings: Finding[] = [];
  let envServerSecret = false;
  if (isTestFile(file.path)) return { findings, envServerSecret };
  const text = file.text;
  const env = isEnvFile(file.path);
  const ignored = env ? ctx.isIgnored(file.path) : !file.inGit;
  const client = !env && isClientFile(file.path, text, ctx.profile);
  const seen = new Set<number>();
  for (const pattern of SECRET_PATTERNS) {
    if (pattern.keyword && !text.includes(pattern.keyword)) continue;
    pattern.re.lastIndex = 0;
    for (let m = pattern.re.exec(text); m; m = pattern.re.exec(text)) {
      if (seen.has(m.index)) continue;
      const hit = pattern.hit(m, text);
      if (!hit) continue;
      // `sk-master-change-this-in-production` has the shape of a key and is a sample value.
      // A JWT is checked by its payload, a private key by its header.
      const sample =
        hit.ruleId !== "private-key" &&
        !/^eyJ/.test(hit.value) &&
        PLACEHOLDER.test(hit.value.replace(/^(?:sk|pk|rk)[-_](?:live|test|ant|or|proj)?[-_]?/i, ""));
      if (sample) continue;
      seen.add(m.index);
      const line = lineAt(text, hit.index);
      const lineText = text.split("\n")[line - 1] ?? "";
      let exposure: Exposure = client ? "browser" : ignored ? "none" : "git";
      let envName: string | undefined;
      if (env) {
        envName = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=/.exec(lineText)?.[1];
        if (envName && PUBLIC_ENV_PREFIX.test(envName) && hit.ruleId !== "stripe-test") exposure = "browser";
      }
      if (exposure === "none") {
        if (hit.severity === "critical") envServerSecret = true;
        continue;
      }
      // A generic match in an .env file is the normal place for a value: only exact formats count there.
      if (env && hit.ruleId === "generic-secret") continue;
      const severity: Severity =
        exposure === "browser" && !hit.local && hit.ruleId !== "stripe-test" ? "critical" : hit.severity;
      const label = envName ? `${file.path}, ${envName}` : undefined;
      const finding = ruleFinding({
        ruleId: hit.ruleId,
        category: "secret_exposure",
        severity,
        impact: hit.impact,
        file: file.path,
        line,
        text,
        secret: hit.value,
        needsVerify: hit.needsVerify,
        label,
        hash: file.hash,
        summary: `${hit.ruleId} в ${file.path}:${line}${envName ? ` (${envName})` : ""}, ${
          exposure === "browser" ? "попадает в браузер" : "попадает в git"
        }, значение ${hit.ruleId === "private-key" ? "‹секрет скрыт›" : maskSecret(hit.value)}.`,
      });
      // localhost, a docker or CI service: a base for development and tests, not the real one.
      if (hit.ruleId === "db-url" && hit.local) {
        finding.human.title = "Пароль от тестовой базы записан в коде";
        finding.human.risk =
          "Похоже на базу для разработки или тестов, сама по себе она не опасна. Но если такой же пароль стоит на настоящей базе, его стоит сменить.";
      }
      findings.push(finding);
    }
  }
  return { findings, envServerSecret };
}

const PUBLIC_SECRET_NAME =
  /\b((?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|NUXT_PUBLIC_)[A-Z0-9_]*(?:SERVICE_ROLE|SERVICE_KEY|SECRET|PRIVATE|PASSWORD|_SK\b)[A-Z0-9_]*)/g;

/** A secret-looking variable with a public prefix: the bundler inlines it into the page. */
export function scanPublicEnvNames(file: SourceFile): Finding[] {
  if (isTestFile(file.path) || !/\.(jsx?|tsx?|mjs|cjs|vue|svelte|astro)$/.test(file.path)) return [];
  const out: Finding[] = [];
  const names = new Set<string>();
  PUBLIC_SECRET_NAME.lastIndex = 0;
  for (let m = PUBLIC_SECRET_NAME.exec(file.text); m; m = PUBLIC_SECRET_NAME.exec(file.text)) {
    if (names.has(m[1])) continue;
    names.add(m[1]);
    const supabase = /SUPABASE/.test(m[1]);
    out.push(
      ruleFinding({
        ruleId: supabase ? "supabase-service-key" : "public-env-secret",
        category: "secret_exposure",
        severity: "critical",
        impact: "data_leak",
        file: file.path,
        line: lineAt(file.text, m.index),
        text: file.text,
        vars: { name: m[1] },
        hash: file.hash,
        snippet: m[1],
        summary: `Переменная ${m[1]} с публичным префиксом: сборщик встраивает её значение в код страницы.`,
      }),
    );
  }
  return out;
}

/** Whether an .env file holds values worth hiding. */
function envHasSecrets(text: string): boolean {
  return text.split(/\r?\n/).some((line) => {
    const m = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*["']?([^"'\s#]+)/.exec(line);
    return !!m && /KEY|SECRET|TOKEN|PASSWORD|PASS|PRIVATE|DATABASE_URL|DSN/i.test(m[1]) && !PLACEHOLDER.test(m[2]);
  });
}

/** `.env` not closed by .gitignore. */
export function scanEnvIgnored(file: SourceFile, ctx: RuleContext): Finding | null {
  if (!isEnvFile(file.path) || ctx.isIgnored(file.path) || !file.text.trim()) return null;
  const secrets = envHasSecrets(file.text);
  return ruleFinding({
    ruleId: "env-not-ignored",
    category: "secret_exposure",
    severity: secrets ? "critical" : "minor",
    impact: "data_leak",
    file: file.path,
    line: 1,
    label: file.path,
    hash: file.hash,
    snippet: file.path,
    summary: `${file.path} не закрыт правилами .gitignore${secrets ? " и содержит ключи" : ""}.`,
  });
}

/** Config rules that look at one file. */
export function scanConfigFile(file: SourceFile, ctx: RuleContext): { findings: Finding[]; checked: string[] } {
  const findings: Finding[] = [];
  const checked: string[] = [];
  const { path, text } = file;
  if (isTestFile(path)) return { findings, checked };
  const name = basename(path);
  const at = (re: RegExp) => {
    const m = re.exec(text);
    return m ? lineAt(text, m.index) : 0;
  };
  if (/^(firestore|storage)\.rules$/.test(name) || name === "database.rules.json") {
    checked.push("firebase");
    const line =
      at(/allow\s+[\w\s,]+:\s*if\s+true\s*;/) ||
      at(/request\.time\s*<\s*timestamp\.date\(/) ||
      at(/"\.(read|write)"\s*:\s*true/);
    if (line)
      findings.push(
        ruleFinding({
          ruleId: "firebase-rules-open",
          category: "rls",
          severity: "critical",
          impact: "data_leak",
          file: path,
          line,
          text,
          hash: file.hash,
        }),
      );
  }
  const code = /\.(jsx?|tsx?|mjs|cjs|py)$/.test(path);
  if (code && /cors|CORSMiddleware|Access-Control-Allow-Origin/i.test(text)) {
    checked.push("cors");
    const anyOrigin =
      /origin\s*:\s*(['"]\*['"]|true)|allow_origins\s*=\s*\[\s*['"]\*['"]|Access-Control-Allow-Origin['"],\s*['"]\*['"]|callback\(null,\s*true\)/.test(
        text,
      );
    const withCredentials =
      /credentials\s*:\s*true|allow_credentials\s*=\s*True|Allow-Credentials['"],\s*['"]true/.test(text);
    // The browser sends cookies by itself, an `Authorization` header never: without cookie sign-in
    // a foreign site gets nothing it could not get by calling the API directly.
    const cookies = /cookie|SessionMiddleware|express-session|withCredentials|set_cookie|httponly/i.test(text);
    if (anyOrigin && withCredentials)
      findings.push(
        ruleFinding({
          ruleId: "cors-credentials-any",
          category: "csrf",
          severity: cookies ? "critical" : "minor",
          impact: "account_takeover",
          attacker: "anyone",
          file: path,
          line: at(/credentials\s*:\s*true|allow_credentials\s*=\s*True|Allow-Credentials/),
          text,
          hash: file.hash,
          needsVerify: !cookies,
        }),
      );
  }
  if (code && /jwt|jose/i.test(text)) {
    const decodeOnly =
      /\bjwt\.decode\(/.test(text) && !/\bjwt\.verify\(|jwtVerify\(/.test(text) && /\.(jsx?|tsx?|mjs|cjs)$/.test(path);
    const line =
      (decodeOnly ? at(/\bjwt\.decode\(/) : 0) ||
      at(/algorithms\s*:\s*\[\s*['"]none['"]/i) ||
      at(/verify_signature['"]\s*:\s*False|verify\s*=\s*False/);
    if (line)
      findings.push(
        ruleFinding({
          ruleId: "jwt-unverified",
          category: "weak_auth",
          severity: "minor",
          impact: "account_takeover",
          file: path,
          line,
          text,
          hash: file.hash,
          needsVerify: true,
        }),
      );
  }
  if (name === "settings.py" || /\.py$/.test(path)) {
    const line = at(/^\s*DEBUG\s*=\s*True\b/m) || at(/\.run\([^)]*debug\s*=\s*True/);
    if (/^\s*DEBUG\s*=|\.run\(/m.test(text)) checked.push("debug");
    if (line)
      findings.push(
        ruleFinding({
          ruleId: "debug-on",
          category: "info_leak",
          severity: "minor",
          impact: "info",
          file: path,
          line,
          text,
          hash: file.hash,
        }),
      );
  }
  if (/^next\.config\.[cm]?[jt]s$/.test(name) || /^vite\.config\.[cm]?[jt]s$/.test(name)) {
    checked.push("sourceMaps");
    const line = at(/productionBrowserSourceMaps\s*:\s*true/) || at(/build\s*:\s*\{[^}]*sourcemap\s*:\s*true/);
    if (line)
      findings.push(
        ruleFinding({
          ruleId: "source-maps-public",
          category: "info_leak",
          severity: "minor",
          impact: "info",
          file: path,
          line,
          text,
          hash: file.hash,
        }),
      );
  }
  if (/^(docker-)?compose[\w.-]*\.ya?ml$/.test(name)) {
    checked.push("compose");
    const line = at(
      /(POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|MYSQL_PASSWORD|MONGO_INITDB_ROOT_PASSWORD)\s*[:=]\s*["']?(postgres|password|root|admin|123456|12345678|example|secret|qwerty)["']?\s*$/m,
    );
    if (line && /["']?\d{4,5}:(5432|3306|27017|6379)["']?/.test(text))
      findings.push(
        ruleFinding({
          ruleId: "compose-default-password",
          category: "weak_auth",
          severity: "minor",
          impact: "data_leak",
          file: path,
          line,
          text,
          hash: file.hash,
        }),
      );
  }
  return { findings, checked };
}

/** Supabase tables that browser code reads, e.g. `supabase.from("orders")`. */
export function clientTables(file: SourceFile, ctx: RuleContext): string[] {
  if (!isClientFile(file.path, file.text, ctx.profile) || !file.text.includes(".from(")) return [];
  const out = new Set<string>();
  const re = /\.from\(\s*['"`]([A-Za-z_][\w]*)['"`]\s*\)/g;
  for (let m = re.exec(file.text); m; m = re.exec(file.text)) out.add(m[1]);
  return [...out];
}

/** RLS state from all Supabase migrations together; later migrations can enable RLS. */
export function scanSupabaseMigrations(
  migrations: SourceFile[],
  browserTables: Set<string>,
): { findings: Finding[]; hints: Hint[]; checked: boolean } {
  const created = new Map<string, { file: SourceFile; line: number }>();
  const rls = new Set<string>();
  const hints: Hint[] = [];
  for (const file of migrations) {
    const text = file.text;
    const createRe = /create\s+table\s+(?:if\s+not\s+exists\s+)?(?:(?:"?public"?)\.)?"?([A-Za-z_]\w*)"?\s*\(/gi;
    for (let m = createRe.exec(text); m; m = createRe.exec(text)) {
      const before = text.slice(Math.max(0, m.index - 1), m.index + m[0].length);
      if (/\b(auth|storage|private|extensions)\./i.test(before)) continue;
      if (!created.has(m[1].toLowerCase())) created.set(m[1].toLowerCase(), { file, line: lineAt(text, m.index) });
    }
    const rlsRe =
      /alter\s+table\s+(?:only\s+)?(?:(?:"?public"?)\.)?"?([A-Za-z_]\w*)"?\s+enable\s+row\s+level\s+security/gi;
    for (let m = rlsRe.exec(text); m; m = rlsRe.exec(text)) rls.add(m[1].toLowerCase());
    const policyRe =
      /create\s+policy[\s\S]{0,300}?\bon\s+(?:(?:"?public"?)\.)?"?([A-Za-z_]\w*)"?[\s\S]{0,300}?(?:using|with\s+check)\s*\(\s*true\s*\)/gi;
    for (let m = policyRe.exec(text); m; m = policyRe.exec(text))
      hints.push({ file: file.path, line: lineAt(text, m.index), pattern: `политика с true на таблице ${m[1]}` });
  }
  const findings: Finding[] = [];
  for (const [table, { file, line }] of created) {
    if (rls.has(table)) continue;
    const browser = browserTables.has(table);
    findings.push(
      ruleFinding({
        ruleId: browser ? "supabase-rls-off" : "supabase-rls-off-server",
        category: "rls",
        severity: browser ? "critical" : "minor",
        impact: "data_leak",
        attacker: "any_user",
        file: file.path,
        line,
        text: file.text,
        vars: { table },
        label: `таблица ${table}`,
        hash: file.hash,
        snippet: `create table ${table}`,
        summary: `Таблица public.${table} создана в ${file.path}:${line} без enable row level security.${
          browser ? " Браузерный код читает её через supabase.from." : ""
        }`,
      }),
    );
    if (!browser) hints.push({ file: file.path, line, pattern: `таблица ${table} без RLS` });
  }
  return { findings, hints, checked: created.size > 0 };
}

/** Next.js project without frame protection headers anywhere. */
export function scanFrameHeaders(
  profile: Profile,
  configs: SourceFile[],
): { finding: Finding | null; checked: boolean } {
  if (!profile.next) return { finding: null, checked: false };
  const nextConfig = configs.find((f) => /(^|\/)next\.config\.[cm]?[jt]s$/.test(f.path));
  if (!nextConfig) return { finding: null, checked: false };
  const protectedSomewhere = configs.some((f) => /X-Frame-Options|frame-ancestors/i.test(f.text));
  if (protectedSomewhere) return { finding: null, checked: true };
  return {
    finding: ruleFinding({
      ruleId: "frame-headers-missing",
      category: "info_leak",
      severity: "minor",
      impact: "info",
      file: nextConfig.path,
      line: 1,
      text: nextConfig.text,
      hash: nextConfig.hash,
      snippet: "frame-headers",
    }),
    checked: true,
  };
}

const HINT_PATTERNS: Array<[RegExp, string]> = [
  [/\beval\(|new Function\(/, "выполнение кода из строки"],
  [/child_process|\bexecSync?\(|spawn\(/, "запуск команд"],
  [/subprocess\.[a-z_]+\([^)]*shell\s*=\s*True|os\.system\(/, "запуск команд"],
  [/\b(query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\(\s*`[^`]*\$\{/, "SQL из шаблонной строки"],
  [/\b(query|execute)\(\s*['"][^'"]*['"]\s*\+/, "SQL склеивается из строк"],
  [/cursor\.execute\(\s*f['"]/, "SQL из f-строки"],
  [/dangerouslySetInnerHTML|v-html=|\.innerHTML\s*=|\{@html/, "вывод HTML"],
  [/\b(readFile|createReadStream|sendFile|open)\([^)]*\b(req|request|params|query|body)\b/, "путь к файлу из запроса"],
  [
    /\b(fetch|axios\.get|requests\.get|httpx\.get)\([^)]*\b(req|request|params|query|body|url)\b/,
    "запрос по адресу из ввода",
  ],
  [/\bredirect\([^)]*\b(req|request|params|query|searchParams)\b/, "редирект по параметру"],
  [/pickle\.loads|yaml\.load\((?![^)]*SafeLoader)/, "десериализация"],
  [/\b(md5|sha1)\(/i, "быстрый хэш"],
  [/res\.(json|send)\(\s*(err|error)\b|error\.stack|err\.stack/, "ошибка уходит клиенту"],
  [/constructEvent\(|webhook/i, "вебхук"],
  [/\bupload|multer|formidable|UploadFile/i, "загрузка файлов"],
  [/system\s*prompt|role\s*:\s*['"]system['"]/i, "промпт модели"],
];

/** Suspicious lines for the AI auditors; not findings. */
export function scanHints(file: SourceFile): Hint[] {
  if (isTestFile(file.path) || !/\.(jsx?|tsx?|mjs|cjs|py|rb|php|go|vue|svelte)$/.test(file.path)) return [];
  const out: Hint[] = [];
  const lines = file.text.split("\n");
  for (let i = 0; i < lines.length && out.length < 12; i++) {
    const line = lines[i];
    if (line.length > 400) continue;
    for (const [re, label] of HINT_PATTERNS)
      if (re.test(line)) {
        out.push({ file: file.path, line: i + 1, pattern: label });
        break;
      }
  }
  return out;
}

/** All per-file rules in one pass. */
export function scanFile(file: SourceFile, ctx: RuleContext): FileResult {
  const secrets = scanSecrets(file, ctx);
  const config = scanConfigFile(file, ctx);
  const env = scanEnvIgnored(file, ctx);
  const findings = [...secrets.findings, ...scanPublicEnvNames(file), ...config.findings, ...(env ? [env] : [])];
  return {
    findings,
    hints: scanHints(file),
    clientTables: clientTables(file, ctx),
    checked: ["secrets", ...(ENV_FILE.test(file.path) ? ["env"] : []), ...config.checked],
    envServerSecret: secrets.envServerSecret,
  };
}

/** Hidden files the listing skips; read by known name in every package folder. */
export function hiddenCandidates(packageDirs: string[]): string[] {
  const names = [
    ".gitignore",
    ".env",
    ".env.local",
    ".env.development",
    ".env.development.local",
    ".env.production",
    ".env.production.local",
    ".env.test",
    ".npmrc",
    ".yarnrc.yml",
    ".pypirc",
  ];
  const dirs = new Set(["", ...packageDirs]);
  const out: string[] = [];
  for (const d of dirs) for (const n of names) out.push(d ? `${d}/${n}` : n);
  return out;
}

export { dirname };
