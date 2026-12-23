/**
 * Small helpers that work in QuickJS: no URL, crypto, atob, Intl or Buffer there.
 */

/** FNV-1a 32-bit as 8 hex chars. Not cryptographic: fingerprints and keys only. */
export function fnv1a(text: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, "0");
}

export function newId(prefix = ""): string {
  return prefix + Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
}

const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/** base64url → UTF-8 string, or null when the input is not base64. */
export function base64UrlDecode(input: string): string | null {
  const s = input.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  const bytes: number[] = [];
  let buffer = 0,
    bits = 0;
  for (const ch of s) {
    const v = B64.indexOf(ch);
    if (v < 0) return null;
    buffer = (buffer << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >> bits) & 0xff);
    }
  }
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b < 0x80) out += String.fromCharCode(b);
    else if (b >= 0xc0 && b < 0xe0 && i + 1 < bytes.length)
      out += String.fromCharCode(((b & 0x1f) << 6) | (bytes[++i] & 0x3f));
    else if (b >= 0xe0 && i + 2 < bytes.length)
      out += String.fromCharCode(((b & 0x0f) << 12) | ((bytes[++i] & 0x3f) << 6) | (bytes[++i] & 0x3f));
    else out += "?";
  }
  return out;
}

/** Payload of a JWT, or null. */
export function jwtPayload(token: string): Record<string, unknown> | null {
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const json = base64UrlDecode(parts[1]);
  if (!json) return null;
  try {
    const value = JSON.parse(json);
    return value && typeof value === "object" ? value : null;
  } catch {
    return null;
  }
}

/** Shannon entropy in bits per character. */
export function entropy(text: string): number {
  if (!text) return 0;
  const counts = new Map<string, number>();
  for (const ch of text) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let e = 0;
  for (const n of counts.values()) {
    const p = n / text.length;
    e -= p * Math.log2(p);
  }
  return e;
}

/** First 4 and last 4 characters; short values are hidden entirely. */
export function maskSecret(value: string): string {
  if (value.length < 12) return "‹секрет скрыт›";
  return `${value.slice(0, 4)}…${value.slice(-4)}`;
}

/** Replaces every occurrence of the given secrets in a text. */
export function redact(text: string, secrets: Iterable<string>): string {
  let out = text;
  for (const s of secrets) if (s && s.length >= 6) out = out.split(s).join("‹секрет скрыт›");
  return out;
}

/** Simple glob: `**` any depth, `*` within a segment, `{a,b}` alternatives. */
export function globToRegExp(glob: string): RegExp {
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") {
        re += glob[i + 2] === "/" ? "(?:.*/)?" : ".*";
        i += glob[i + 2] === "/" ? 2 : 1;
      } else re += "[^/]*";
    } else if (c === "?") re += "[^/]";
    else if (c === "{" && glob.indexOf("}", i) > i) {
      const end = glob.indexOf("}", i);
      re += `(?:${glob
        .slice(i + 1, end)
        .split(",")
        .map((p) => p.replace(/[.+^$()|[\]{}\\]/g, "\\$&"))
        .join("|")})`;
      i = end;
      // An unclosed brace is a plain character: `indexOf` gave -1 and sent the loop back to the start.
    } else re += c.replace(/[.+^$()|[\]{}\\]/g, "\\$&");
  }
  return new RegExp(`^${re}$`);
}

/**
 * Approximate .gitignore matcher (no negation precedence subtleties).
 * Returns a function telling whether a project-relative path is ignored.
 */
export function gitignoreMatcher(text: string): (path: string) => boolean {
  const rules: Array<{ re: RegExp; negate: boolean }> = [];
  for (const raw of text.split(/\r?\n/)) {
    let line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const negate = line.startsWith("!");
    if (negate) line = line.slice(1);
    const dirOnly = line.endsWith("/");
    if (dirOnly) line = line.slice(0, -1);
    const anchored = line.startsWith("/") || line.includes("/");
    if (line.startsWith("/")) line = line.slice(1);
    const body = globToRegExp(line).source.slice(1, -1);
    const re = new RegExp(`${anchored ? "^" : "(?:^|/)"}${body}${dirOnly ? "/" : "(?:/|$)"}`);
    rules.push({ re, negate });
  }
  return (path: string) => {
    let ignored = false;
    for (const r of rules) if (r.re.test(path)) ignored = !r.negate;
    return ignored;
  };
}

/** Lets other work run between chunks: QuickJS stops synchronous code after 2 s. */
export const yieldNow = () => new Promise<void>((resolve) => setTimeout(resolve, 0));
export const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

/** Loose version compare: numeric parts first, then pre-release tags sort before releases. */
export function compareVersions(a: string, b: string): number {
  const clean = (v: string) => v.replace(/^[v=]/, "").split("+")[0];
  const [ma, pa = ""] = clean(a).split("-", 2);
  const [mb, pb = ""] = clean(b).split("-", 2);
  const na = ma.split(".").map((x) => parseInt(x, 10) || 0);
  const nb = mb.split(".").map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(na.length, nb.length); i++) {
    const d = (na[i] ?? 0) - (nb[i] ?? 0);
    if (d) return d < 0 ? -1 : 1;
  }
  if (pa && !pb) return -1;
  if (!pa && pb) return 1;
  return pa < pb ? -1 : pa > pb ? 1 : 0;
}

/** 1-based line number of a character offset. */
export function lineAt(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset && i < text.length; i++) if (text.charCodeAt(i) === 10) line++;
  return line;
}

/** Up to `radius` lines around a line, numbered, secrets already redacted by the caller. */
export function excerpt(text: string, line: number, radius = 2): string {
  const lines = text.split("\n");
  const from = Math.max(1, line - radius),
    to = Math.min(lines.length, line + radius);
  const out: string[] = [];
  for (let i = from; i <= to; i++) out.push(`${i}  ${lines[i - 1].slice(0, 200)}`);
  return out.join("\n");
}

/** Code fragment normalized for fingerprints: no whitespace, at most 200 chars. */
export function normalizeSnippet(text: string): string {
  return text.replace(/\s+/g, "").slice(0, 200);
}

export const basename = (p: string) => p.slice(p.lastIndexOf("/") + 1);
export const dirname = (p: string) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "");
export const join = (dir: string, name: string) => (dir ? `${dir}/${name}` : name);
