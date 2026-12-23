import { isTestFile } from "./profile";
import type { ChecklistId, MapArea, ProjectMap } from "./prompts";

/**
 * One auditor prompt carries the code of its area inline, so an area is sized by bytes: about
 * 20 000 tokens of code. The whole prompt is sent again on every turn of the agent, so a smaller
 * area costs less per turn, stalls and circles less, and a model keeps all of it in view.
 * A bigger area is split, not cut.
 */
export const AREA_BYTES = 80_000;
/** And by count, so that an area of many tiny files stays readable. */
export const AREA_FILES = 40;
/** Size assumed for a file the listing gave no size for. */
const UNKNOWN_SIZE = 4_000;
/** Rough time of one area for one agent, for the estimate on the start screen. */
const MINUTES_PER_AREA = 3;
const MAP_MINUTES = 3;

const CODE = /\.(jsx?|tsx?|mjs|cjs|vue|svelte|astro|py|rb|php|go|rs|java|kt|cs|swift|dart|sql|rules)$/i;
const BUILT = /(^|\/)(dist|build|out|\.next|\.nuxt|\.output|coverage|vendor|generated|__generated__)\//i;
const ALL: ChecklistId[] = ["access", "input", "secrets_config", "integrations"];

/** Project code the auditors should read: no tests, examples, builds or minified bundles. */
export function isAuditCode(path: string): boolean {
  return CODE.test(path) && !BUILT.test(path) && !isTestFile(path) && !/\.min\.js$/i.test(path);
}

export type Sizes = ReadonlyMap<string, number>;

/** Files in order, packed into parts of at most `AREA_BYTES` and `AREA_FILES`; a huge file gets a part of its own. */
function pack(files: string[], sizes?: Sizes): string[][] {
  const out: string[][] = [];
  let part: string[] = [];
  let bytes = 0;
  for (const f of files) {
    const size = sizes?.get(f) ?? UNKNOWN_SIZE;
    if (part.length && (bytes + size > AREA_BYTES || part.length >= AREA_FILES)) {
      out.push(part);
      part = [];
      bytes = 0;
    }
    part.push(f);
    bytes += size;
  }
  if (part.length) out.push(part);
  return out;
}

/** Folder that groups uncovered files: two levels deep, like `app/api` or `src/server`. */
function groupOf(path: string): string {
  const parts = path.split("/");
  return parts.length > 2 ? parts.slice(0, 2).join("/") : parts.length > 1 ? parts[0] : ".";
}

/**
 * Areas the auditors go through, sized by the project rather than capped: the cartographer's
 * areas split into parts of `AREA_BYTES`, then every code file no area names gets an area of its
 * own folder. A big project means more areas, never unread code.
 */
export function planAreas(map: Pick<ProjectMap, "areas">, paths: string[], sizes?: Sizes): MapArea[] {
  const areas: MapArea[] = [];
  const covered = new Set<string>();
  const claimed = claimFiles(map.areas ?? [], paths);
  for (const [index, area] of (map.areas ?? []).entries()) {
    const files = claimed[index];
    if (!files.length) continue;
    for (const f of files) covered.add(f);
    const parts = pack(files, sizes);
    parts.forEach((part, i) =>
      areas.push({
        ...area,
        id: parts.length > 1 ? `${area.id}~${i + 1}` : area.id,
        title: parts.length > 1 ? `${area.title}, часть ${i + 1}` : area.title,
        files: part,
        checklists: area.checklists?.length ? area.checklists : ALL,
      }),
    );
  }
  const rest = new Map<string, string[]>();
  for (const p of paths) {
    if (covered.has(p) || !isAuditCode(p)) continue;
    const g = groupOf(p);
    rest.set(g, [...(rest.get(g) ?? []), p]);
  }
  for (const [group, files] of [...rest.entries()].sort((a, b) => b[1].length - a[1].length)) {
    const parts = pack(files.sort(), sizes);
    parts.forEach((part, i) =>
      areas.push({
        id: `cov:${group}:${i + 1}`,
        title: `${group === "." ? "Корень проекта" : group}${parts.length > 1 ? `, часть ${i + 1}` : ""}`,
        why: "Код, который не попал в карту проверки",
        files: part,
        checklists: ALL,
      }),
    );
  }
  return areas;
}

/** A folder or file the cartographer named: `src/api`, `src/api/`, `src/api/**`, `./src/api`. */
function claimOf(path: string): string {
  return path
    .trim()
    .replace(/^\.\//, "")
    .replace(/\/\*\*(\/\*)?$|\/\*$/, "")
    .replace(/\/+$/, "");
}

/**
 * Project files of each area. The cartographer names folders (or single files) instead of listing
 * every file: a much shorter answer. A file goes to the area with the most specific claim, so
 * `src/api/admin` wins over `src` and no file is audited twice. Folders bring their code only.
 */
function claimFiles(mapAreas: Array<Pick<MapArea, "files" | "paths">>, paths: string[]): string[][] {
  const claims = mapAreas.map((a) => [...(a.paths ?? []), ...(a.files ?? [])].map(claimOf).filter(Boolean));
  const out = mapAreas.map(() => [] as string[]);
  for (const p of paths) {
    let best = -1;
    let exact = false;
    let length = -1;
    claims.forEach((list, i) => {
      for (const c of list)
        if ((p === c || p.startsWith(`${c}/`)) && c.length > length) {
          best = i;
          length = c.length;
          exact = p === c;
        }
    });
    if (best >= 0 && (exact || isAuditCode(p))) out[best].push(p);
  }
  return out;
}

/** Files that tell the cartographer how the project is wired: routing, middleware, auth, configs. */
const KEY =
  /(^|\/)(middleware|proxy|routes?|router|server|app|main|index|auth|session|firebase\.json|firestore\.rules|storage\.rules|database\.rules\.json|(next|nuxt|vite|astro|svelte)\.config\.[cm]?[jt]s|vercel\.json|netlify\.toml|docker-compose\.ya?ml)[^/]*$/i;
const KEY_FILE_BYTES = 20_000;
export const KEY_FILES_BYTES = 60_000;

/** Up to `KEY_FILES_BYTES` of key files for the cartographer, shallow ones first. */
export function keyFiles(paths: string[], sizes?: Sizes): string[] {
  const depth = (p: string) => p.split("/").length;
  const out: string[] = [];
  let bytes = 0;
  for (const p of paths
    .filter((p) => KEY.test(p) && !BUILT.test(p) && !isTestFile(p) && depth(p) <= 4)
    .sort((a, b) => depth(a) - depth(b) || a.localeCompare(b))) {
    const size = sizes?.get(p) ?? UNKNOWN_SIZE;
    if (size > KEY_FILE_BYTES || bytes + size > KEY_FILES_BYTES) continue;
    out.push(p);
    bytes += size;
  }
  return out;
}

/** Halves of an area for a second try after an agent went in circles or stalled. */
export function splitArea(area: MapArea): [MapArea, MapArea] | null {
  if (area.files.length < 2) return null;
  const mid = Math.ceil(area.files.length / 2);
  return [
    { ...area, id: `${area.id}/a`, title: area.title, files: area.files.slice(0, mid) },
    { ...area, id: `${area.id}/b`, title: area.title, files: area.files.slice(mid) },
  ];
}

/** Files whose path says they handle input, access, money or the outside world. */
const RISKY =
  /(auth|login|signin|signup|session|token|oauth|password|passw|admin|role|permission|access|acl|api|route|router|server|middleware|handler|controller|webhook|payment|billing|checkout|stripe|order|upload|download|file|ipc|preload|bridge|protocol|deeplink|window|webview|db|sql|query|supabase|firebase|secret|crypto|sandbox|plugin|exec|shell|spawn|command|proxy|fetch|http|mcp|remote|sync|share)/i;
/** Areas the standard check audits: the riskiest code of a big project, about 1.4 MB of it. */
export const STANDARD_AREAS = 18;

/** How risky an area looks: entry points from the map count most, then files with risky names. */
export function riskScore(map: Pick<ProjectMap, "entrypoints">, area: MapArea): number {
  const files = new Set(area.files);
  const entries = (map.entrypoints ?? [])
    .filter((e) => files.has(e.file))
    .reduce((n, e) => n + (e.userData ? 2 : 1) + (e.auth === "none" ? 1 : 0), 0);
  const named = area.files.filter((f) => RISKY.test(f)).length;
  return entries * 4 + named + (RISKY.test(`${area.title} ${area.id}`) ? 2 : 0);
}

/** The standard check: the `STANDARD_AREAS` riskiest areas, riskiest first. */
export function focusAreas(map: Pick<ProjectMap, "entrypoints">, areas: MapArea[]): MapArea[] {
  return areas
    .map((area, i) => ({ area, i, score: riskScore(map, area) }))
    .sort((a, b) => b.score - a.score || a.i - b.i)
    .slice(0, STANDARD_AREAS)
    .map((x) => x.area);
}

/** What the full and the standard checks are likely to take, before the cartographer has run. */
export function estimateFullCheck(
  paths: string[],
  workers: number,
  sizes?: Sizes,
): { areas: number; codeFiles: number; minutes: number; standard: { areas: number; minutes: number } } {
  const codeFiles = paths.filter(isAuditCode).length;
  const areas = planAreas({ areas: [] }, paths, sizes).length;
  const time = (n: number) => MAP_MINUTES + Math.ceil((n * MINUTES_PER_AREA) / Math.max(1, workers));
  const standard = Math.min(areas, STANDARD_AREAS);
  return { areas, codeFiles, minutes: time(areas), standard: { areas: standard, minutes: time(standard) } };
}
