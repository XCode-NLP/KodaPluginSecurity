/**
 * Code around an audit area: the files its files import and the declarations in them. An auditor
 * sees only its own area inline; a route in one area and the handler or the check in another is
 * where a real path of attack often runs. Signatures are cheap context: the auditor knows the
 * helper exists and what it takes, and opens its body only when the attack depends on it.
 */
import type { CandidateCode } from "./prompts";
import { dirname } from "./util";

/** `dir` + a relative path, with `.` and `..` resolved; null when it leaves the project. */
function resolve(dir: string, rel: string): string | null {
  const parts = dir ? dir.split("/") : [];
  for (const part of rel.split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") {
      if (!parts.length) return null;
      parts.pop();
    } else parts.push(part);
  }
  return parts.join("/");
}

const JS_EXT = ["", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", "/index.ts", "/index.tsx", "/index.js", "/index.jsx"];
const JS_IMPORT = /(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*|^\s*import\s+)["']([^"']+)["']/gm;
const PY_IMPORT = /^\s*from\s+(\.*[\w.]*)\s+import\b|^\s*import\s+([\w.]+)/gm;

/** Project files that `path` imports, resolved against the project's own file list. */
export function importsOf(path: string, text: string, known: ReadonlySet<string>): string[] {
  const out = new Set<string>();
  if (/\.py$/i.test(path)) {
    for (const m of text.matchAll(PY_IMPORT)) {
      const spec = m[1] ?? m[2] ?? "";
      const dots = /^\.+/.exec(spec)?.[0].length ?? 0;
      const rest = spec.slice(dots).replace(/\./g, "/");
      let base = dots ? dirname(path) : "";
      for (let i = 1; i < dots; i++) base = dirname(base);
      const stem = rest ? resolve(base, rest) : base;
      if (stem === null) continue;
      for (const candidate of [`${stem}.py`, `${stem}/__init__.py`]) if (known.has(candidate)) out.add(candidate);
    }
  } else {
    for (const m of text.matchAll(JS_IMPORT)) {
      const spec = m[1];
      let stem: string | null = null;
      if (spec.startsWith(".")) stem = resolve(dirname(path), spec);
      // The usual alias of Next.js, Vite and Nuxt projects.
      else if (spec.startsWith("@/") || spec.startsWith("~/")) stem = spec.slice(2);
      if (stem === null) continue;
      const clean = stem.replace(/\.(js|mjs|cjs)$/, "");
      for (const ext of JS_EXT) {
        const candidates = ext ? [clean + ext] : [stem];
        if (!stem.startsWith("src/") && (spec.startsWith("@/") || spec.startsWith("~/")))
          candidates.push(`src/${clean}${ext}`);
        const hit = candidates.find((c) => known.has(c));
        if (hit) {
          out.add(hit);
          break;
        }
      }
    }
  }
  out.delete(path);
  return [...out];
}

const DECLARATION =
  /^\s*(?:export\s+(?:default\s+)?(?:async\s+)?(?:function\*?|class|const|let|interface|type)\s|(?:async\s+)?function\*?\s+\w|(?:async\s+)?def\s+\w|class\s+\w|(?:public|private|protected|static|async)\s+[\w<>[\], ]*\w+\s*\(|module\.exports\b|exports\.\w+\s*=)/;
const MAX_LINE = 200;

/** Declaration lines of a file, numbered like the inline code («12|export function …»). */
export function signaturesOf(text: string, limit = 25): string[] {
  const out: string[] = [];
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  for (let i = 0; i < lines.length && out.length < limit; i++) {
    const line = lines[i];
    if (!DECLARATION.test(line)) continue;
    out.push(`${i + 1}|${line.trim().slice(0, MAX_LINE)}`);
  }
  return out;
}

/** A class method without modifiers: «  getDeviceStatus(code: string) {», not «  if (x) {». */
const METHOD =
  /^\s+(?!(?:if|for|while|switch|catch|return|function|await|new|else|typeof|super|this)\b)\w+\s*\(.*\)\s*(?::\s*[^=;]+)?\{\s*$/;

/**
 * A map of a big file: every declaration and method with its line number. The agent opens the
 * function it needs by these lines instead of reading the whole file into its context.
 */
export function outlineOf(text: string, limit = 150): string[] {
  const out: string[] = [];
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  for (let i = 0; i < lines.length && out.length < limit; i++) {
    const line = lines[i];
    if (!DECLARATION.test(line) && !METHOD.test(line)) continue;
    out.push(`${i + 1}|${line.trim().slice(0, MAX_LINE)}`);
  }
  return out;
}

const PACKAGE_IMPORT =
  /(?:\bfrom\s*|\bimport\s*\(\s*|\brequire\s*\(\s*|^\s*import\s+)["']((?:@[\w.-]+\/)?[\w.-]+)(?:\/[^"']*)?["']/gm;

/** npm packages a JS or TS file imports by name (not relative paths, not node: builtins). */
export function packagesOf(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(PACKAGE_IMPORT)) if (!m[1].startsWith(".")) out.add(m[1]);
  return [...out];
}

/** The lines around each place of a big file, in order; what lies between them, as declarations. */
export function codeAround(
  path: string,
  text: string,
  places: Array<{ startLine?: number; endLine?: number }>,
  lines = { before: 40, after: 100 },
): CandidateCode {
  const all = text.replace(/\r\n?/g, "\n").split("\n");
  const ranges = places
    .map((p) => {
      const start = p.startLine || 1;
      const end = Math.max(p.endLine || 0, start);
      return [Math.max(1, start - lines.before), Math.min(all.length, end + lines.after)];
    })
    .sort((a, b) => a[0] - b[0]);
  const merged: number[][] = [];
  for (const r of ranges) {
    const last = merged[merged.length - 1];
    if (last && r[0] <= last[1] + 1) last[1] = Math.max(last[1], r[1]);
    else merged.push([...r]);
  }
  const outline = outlineOf(text, 400);
  const between = (from: number, to: number) =>
    outline.filter((l) => {
      const n = Number(l.slice(0, l.indexOf("|")));
      return n >= from && n <= to;
    });
  const parts: NonNullable<CandidateCode["parts"]> = [];
  let next = 1;
  for (const [from, to] of merged) {
    if (from > next) parts.push({ outline: between(next, from - 1) });
    parts.push({ text: all.slice(from - 1, to).join("\n"), firstLine: from });
    next = to + 1;
  }
  if (next <= all.length) parts.push({ outline: between(next, all.length) });
  return { path, text: "", firstLine: merged[0]?.[0] ?? 1, whole: false, parts };
}
