import type { Profile, ProjectKind } from "./types";
import { basename, dirname } from "./util";

/** Manifests the profile reads by exact name, in any package folder. */
export const MANIFEST_NAMES = [
  "package.json",
  "requirements.txt",
  "pyproject.toml",
  "go.mod",
  "Gemfile",
  "composer.json",
  "Cargo.toml",
];

const DEP_SIGNS: Array<[RegExp, string, "framework" | "service"]> = [
  [/^next$/, "Next.js", "framework"],
  [/^vite$/, "Vite", "framework"],
  [/^react-scripts$/, "React", "framework"],
  [/^expo$/, "Expo", "framework"],
  [/^nuxt$/, "Nuxt", "framework"],
  [/^@sveltejs\/kit$/, "SvelteKit", "framework"],
  [/^express$/, "Express", "framework"],
  [/^fastify$/, "Fastify", "framework"],
  [/^@nestjs\/core$/, "NestJS", "framework"],
  [/^hono$/, "Hono", "framework"],
  [/^(telegraf|grammy|node-telegram-bot-api)$/, "Telegram-бот", "framework"],
  [/^electron$/, "Electron", "framework"],
  [/^@tauri-apps\/api$/, "Tauri", "framework"],
  [/^react-native$/, "React Native", "framework"],
  [/^@supabase\//, "Supabase", "service"],
  [/^firebase(-admin)?$/, "Firebase", "service"],
  [/^stripe$|^@stripe\//, "Stripe", "service"],
  [/^@yookassa\//, "ЮKassa", "service"],
  [/^openai$/, "OpenAI", "service"],
  [/^@anthropic-ai\/sdk$/, "Anthropic", "service"],
  [/^(mongoose|mongodb)$/, "MongoDB", "service"],
  [/^(pg|postgres|@prisma\/client|drizzle-orm)$/, "PostgreSQL", "service"],
];

const PY_SIGNS: Array<[RegExp, string, "framework" | "service"]> = [
  [/^fastapi\b/i, "FastAPI", "framework"],
  [/^django\b/i, "Django", "framework"],
  [/^flask\b/i, "Flask", "framework"],
  [/^(aiogram|python-telegram-bot)\b/i, "Telegram-бот", "framework"],
  [/^supabase\b/i, "Supabase", "service"],
  [/^stripe\b/i, "Stripe", "service"],
  [/^openai\b/i, "OpenAI", "service"],
  [/^(psycopg|asyncpg|sqlalchemy)/i, "PostgreSQL", "service"],
];

const EXT_LANG: Record<string, string> = {
  ts: "TypeScript",
  tsx: "TypeScript",
  js: "JavaScript",
  jsx: "JavaScript",
  mjs: "JavaScript",
  py: "Python",
  go: "Go",
  rb: "Ruby",
  php: "PHP",
  rs: "Rust",
  java: "Java",
  kt: "Kotlin",
  swift: "Swift",
  dart: "Dart",
};

/** Builds the stack profile from file paths and the texts of manifests. */
export function detectProfile(name: string, paths: string[], manifests: Record<string, string>): Profile {
  const frameworks = new Set<string>(),
    services = new Set<string>(),
    langs = new Map<string, number>();
  const packageDirs = new Set<string>();
  const add = (kind: "framework" | "service", label: string) =>
    (kind === "framework" ? frameworks : services).add(label);
  for (const [path, text] of Object.entries(manifests)) {
    packageDirs.add(dirname(path));
    const file = basename(path);
    if (file === "package.json") {
      try {
        const pkg = JSON.parse(text);
        for (const dep of [...Object.keys(pkg.dependencies ?? {}), ...Object.keys(pkg.devDependencies ?? {})])
          for (const [re, label, kind] of DEP_SIGNS) if (re.test(dep)) add(kind, label);
      } catch {
        /* a broken package.json does not stop the check */
      }
    } else if (file === "requirements.txt" || file === "pyproject.toml") {
      for (const line of text.split(/\r?\n/)) {
        const dep = line.replace(/^\s*["']?/, "").trim();
        for (const [re, label, kind] of PY_SIGNS) if (re.test(dep)) add(kind, label);
      }
    }
  }
  let bin = false;
  for (const [path, text] of Object.entries(manifests))
    if (basename(path) === "package.json" && /"bin"\s*:/.test(text)) bin = true;
  for (const p of paths) {
    const ext = /\.([a-z0-9]+)$/i.exec(p)?.[1]?.toLowerCase();
    const lang = ext ? EXT_LANG[ext] : undefined;
    if (lang) langs.set(lang, (langs.get(lang) ?? 0) + 1);
    if (/(^|\/)supabase\/(migrations|config\.toml)/.test(p)) services.add("Supabase");
    if (/(^|\/)(firestore|storage)\.rules$|(^|\/)firebase\.json$/.test(p)) services.add("Firebase");
    if (/(^|\/)next\.config\.[cm]?[jt]s$/.test(p)) frameworks.add("Next.js");
    if (/(^|\/)src-tauri\/tauri\.conf\.json$/.test(p)) frameworks.add("Tauri");
  }
  const languages = [...langs.entries()].sort((a, b) => b[1] - a[1]).map(([l]) => l);
  const mainParts = [...frameworks].slice(0, 2).concat([...services].slice(0, 1));
  const label = mainParts.length
    ? mainParts.length === 1
      ? mainParts[0]
      : `${mainParts.slice(0, -1).join(", ")} и ${mainParts.at(-1)}`
    : languages.slice(0, 2).join(" и ") || "Проект";
  return {
    name,
    label,
    frameworks: [...frameworks],
    services: [...services],
    languages,
    packageDirs: [...packageDirs].sort(),
    spa: frameworks.has("Vite") || frameworks.has("React") || frameworks.has("Expo"),
    next: frameworks.has("Next.js"),
    kind: projectKind(frameworks, paths, bin),
  };
}

const WEB = ["Next.js", "Nuxt", "SvelteKit", "Express", "Fastify", "NestJS", "Hono", "FastAPI", "Django", "Flask"];

/** Desktop and mobile apps first: they often bundle a web stack too (Vite, React). */
function projectKind(frameworks: Set<string>, paths: string[], bin: boolean): ProjectKind {
  if (frameworks.has("Electron") || frameworks.has("Tauri")) return "desktop";
  if (frameworks.has("Expo") || frameworks.has("React Native")) return "mobile";
  if (paths.some((p) => /\.(swift|kt)$/.test(p)) && !paths.some((p) => /\.(tsx?|jsx?|py)$/.test(p))) return "mobile";
  if (WEB.some((f) => frameworks.has(f)) || frameworks.has("Vite") || frameworks.has("React")) return "web";
  if (frameworks.has("Telegram-бот")) return "bot";
  if (bin) return "cli";
  if (paths.some((p) => /(^|\/)(pages|app|routes|api|server|public)\//.test(p))) return "web";
  return "library";
}

const SERVER_DIR = /(^|\/)(server|api|functions|supabase\/functions|backend|scripts|lib\/server|app\/api)(\/|$)/;

/** Whether this file ends up in the browser bundle (an approximation by path and framework). */
export function isClientFile(path: string, text: string, profile: Profile): boolean {
  if (/(^|\/)public\//.test(path) || /\.html?$/.test(path)) return true;
  if (!/\.(jsx?|tsx?|mjs|vue|svelte)$/.test(path)) return false;
  if (/^\s*["']use server["']/m.test(text)) return false;
  if (/^\s*["']use client["']/m.test(text)) return true;
  if (profile.next && /(^|\/)pages\//.test(path) && !/(^|\/)pages\/api\//.test(path)) return true;
  if (profile.spa && /(^|\/)src\//.test(path) && !SERVER_DIR.test(path)) return true;
  if (/\.(vue|svelte)$/.test(path)) return true;
  return false;
}

/** Test, fixture and example files: secrets there are expected placeholders. */
export function isTestFile(path: string): boolean {
  return (
    /(^|\/)(test|tests|__tests__|spec|specs|fixtures?|__fixtures__|mocks?|__mocks__|examples?|e2e)\//i.test(path) ||
    /\.(test|spec|stories)\.[a-z]+$/i.test(path) ||
    /\.(example|sample|template|dist)$/i.test(path)
  );
}
