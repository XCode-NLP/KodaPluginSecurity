/**
 * Lock-file parsers. Each returns the exact installed versions; formats are read as text
 * (no YAML/TOML libraries: QuickJS bundle stays small and the formats are line based).
 */
import type { Dependency } from "./types";
import { basename, dirname, join } from "./util";

const lockEcosystems: Record<string, string> = {
  "package-lock.json": "npm",
  "npm-shrinkwrap.json": "npm",
  "pnpm-lock.yaml": "npm",
  "yarn.lock": "npm",
  "bun.lock": "npm",
  "poetry.lock": "PyPI",
  "uv.lock": "PyPI",
  "Pipfile.lock": "PyPI",
  "requirements.txt": "PyPI",
  "go.mod": "Go",
  "Gemfile.lock": "RubyGems",
  "composer.lock": "Packagist",
  "Cargo.lock": "crates.io",
};

export const LOCKFILE_NAMES = Object.keys(lockEcosystems);
export const lockEcosystem = (path: string) => lockEcosystems[basename(path)];

/** Manifests that say which dependencies are direct and which are dev-only. */
export interface DirectInfo {
  prod: Set<string>;
  dev: Set<string>;
}

export function npmDirect(packageJson: string | undefined): DirectInfo {
  const info: DirectInfo = { prod: new Set(), dev: new Set() };
  if (!packageJson) return info;
  try {
    const pkg = JSON.parse(packageJson);
    for (const k of Object.keys(pkg.dependencies ?? {})) info.prod.add(k);
    for (const k of Object.keys(pkg.optionalDependencies ?? {})) info.prod.add(k);
    for (const k of Object.keys(pkg.peerDependencies ?? {})) info.prod.add(k);
    for (const k of Object.keys(pkg.devDependencies ?? {})) if (!info.prod.has(k)) info.dev.add(k);
  } catch {
    /* ignore */
  }
  return info;
}

/**
 * JSON with comments and trailing commas (bun.lock). Strings are copied as they are: a registry URL
 * or a git spec holds `//`, and cutting it as a comment used to break the whole file.
 */
export function parseJsonc(text: string): any {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      out += text.slice(i, j + 1);
      i = j;
    } else if (c === "/" && text[i + 1] === "/") {
      while (i + 1 < text.length && text[i + 1] !== "\n") i++;
    } else if (c === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      i = end < 0 ? text.length : end + 1;
    } else if (c === ",") {
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j])) j++;
      if (text[j] !== "}" && text[j] !== "]") out += c;
    } else out += c;
  }
  return JSON.parse(out);
}

/**
 * The project's own packages (workspaces, local paths, git checkouts) are not on a registry: OSV
 * knows nothing about them, and a public package of the same name gave a false finding. Their names
 * are also the owner's business, so they never leave the machine.
 */
const LOCAL_SPEC = /@(?:workspace:|link:|portal:|file:|git[+:]|github:|https?:)/;
const isLocalResolved = (resolved: unknown) =>
  typeof resolved === "string" && !/^https?:\/\//.test(resolved);

function npmEntries(file: string, text: string, direct: DirectInfo): Dependency[] {
  const out: Dependency[] = [];
  const data = JSON.parse(text);
  const push = (name: string, version: string, dev: boolean) => {
    if (!name || !version || version.startsWith("file:") || version.startsWith("link:")) return;
    out.push({
      ecosystem: "npm",
      name,
      version,
      dev,
      direct: direct.prod.has(name) || direct.dev.has(name),
      file,
    });
  };
  if (data.packages) {
    for (const [key, value] of Object.entries<any>(data.packages)) {
      // "" is the root, a key outside node_modules is a workspace folder, `link` points at one.
      if (!key.includes("node_modules/") || value?.link || isLocalResolved(value?.resolved)) continue;
      const name = value.name ?? key.slice(key.lastIndexOf("node_modules/") + "node_modules/".length);
      push(name, value.version, !!value.dev);
    }
  } else if (data.dependencies) {
    const walk = (deps: Record<string, any>) => {
      for (const [name, value] of Object.entries<any>(deps)) {
        push(name, value.version, !!value.dev);
        if (value.dependencies) walk(value.dependencies);
      }
    };
    walk(data.dependencies);
  }
  return out;
}

function pnpmEntries(file: string, text: string, direct: DirectInfo): Dependency[] {
  const out: Dependency[] = [];
  const seen = new Set<string>();
  let inPackages = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^(packages|snapshots):\s*$/.test(line)) {
      inPackages = true;
      continue;
    }
    if (/^\S/.test(line)) inPackages = false;
    if (!inPackages) continue;
    // "  /next@14.1.0:" (v6) or "  next@14.1.0(react@18.2.0):" (v9) or "  '@scope/x@1.0.0':"
    const m = /^ {2}['"]?\/?((?:@[^/@\s]+\/)?[^@\s'"(]+)[@/](\d[^:('"\s]*)/.exec(line);
    if (!m) continue;
    const key = `${m[1]}@${m[2]}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({
      ecosystem: "npm",
      name: m[1],
      version: m[2],
      dev: direct.dev.has(m[1]) && !direct.prod.has(m[1]),
      direct: direct.prod.has(m[1]) || direct.dev.has(m[1]),
      file,
    });
  }
  return out;
}

function yarnEntries(file: string, text: string, direct: DirectInfo): Dependency[] {
  const out: Dependency[] = [];
  let names: string[] = [];
  for (const line of text.split(/\r?\n/)) {
    if (/^\S.*:\s*$/.test(line) && !line.startsWith("#") && !line.startsWith("__metadata")) {
      const specs = line
        .replace(/:\s*$/, "")
        .split(",")
        .map((s) => s.trim().replace(/^"|"$/g, ""));
      // `app@workspace:.` is a package of the project itself.
      names = specs.some((spec) => LOCAL_SPEC.test(spec))
        ? []
        : specs.map((spec) => {
            // The name ends at its first `@` after a scope: `x@patch:x@npm%3A1.0.0#…` is `x`.
            const at = spec.indexOf("@", 1);
            return at > 0 ? spec.slice(0, at) : spec;
          });
      continue;
    }
    const v = /^\s+version:?\s+"?([^"\s]+)"?/.exec(line);
    if (v && names.length) {
      const name = names[0];
      out.push({
        ecosystem: "npm",
        name,
        version: v[1],
        dev: direct.dev.has(name) && !direct.prod.has(name),
        direct: direct.prod.has(name) || direct.dev.has(name),
        file,
      });
      names = [];
    }
  }
  return out;
}

function bunEntries(file: string, text: string, direct: DirectInfo): Dependency[] {
  const data = parseJsonc(text);
  const out: Dependency[] = [];
  for (const value of Object.values<any>(data.packages ?? {})) {
    const spec = Array.isArray(value) ? String(value[0]) : "";
    const at = spec.lastIndexOf("@");
    if (at <= 0) continue;
    const name = spec.slice(0, at),
      version = spec.slice(at + 1);
    if (!/^\d/.test(version)) continue;
    out.push({
      ecosystem: "npm",
      name,
      version,
      dev: direct.dev.has(name) && !direct.prod.has(name),
      direct: direct.prod.has(name) || direct.dev.has(name),
      file,
    });
  }
  return out;
}

/**
 * Whether a `[[package]]` block comes from a registry. The project's own crates in Cargo.lock have
 * no `source`; uv.lock marks local and git packages with `editable`, `virtual`, `path` and the like;
 * poetry.lock gives them a `[package.source]` of type git, directory, file or url.
 */
const FROM_REGISTRY: Record<string, (block: string) => boolean> = {
  "Cargo.lock": (block) => /^source\s*=\s*"(?:registry|sparse)\+/m.test(block),
  "uv.lock": (block) => !/^source\s*=\s*\{\s*(?:editable|virtual|directory|path|git|url)\s*=/m.test(block),
  "poetry.lock": (block) => !/^\[package\.source\][^[]*^type\s*=\s*"(?:git|directory|file|url)"/m.test(block),
};

/** `[[package]]` blocks with name and version (poetry.lock, uv.lock, Cargo.lock). */
function tomlPackages(file: string, text: string, ecosystem: string): Dependency[] {
  const out: Dependency[] = [];
  const registry = FROM_REGISTRY[basename(file)] ?? (() => true);
  for (const block of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = /^name\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    const version = /^version\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    if (!name || !version || !registry(block)) continue;
    const category = /^category\s*=\s*"([^"]+)"/m.exec(block)?.[1];
    out.push({ ecosystem, name, version, dev: category === "dev", direct: false, file });
  }
  return out;
}

/** Optional dependency groups of the project that only its developers install. */
const DEV_GROUP = /^(?:dev|develop|development|test|tests|testing|lint|linters?|docs?|typing|types|ci|tools?)$/i;

type UvRef = { name: string; extras: string[] };

/** `{ name = "x", extra = ["a"] }` entries of a TOML list. */
function uvRefs(list: string): UvRef[] {
  const out: UvRef[] = [];
  for (const m of list.matchAll(/\{\s*name\s*=\s*"([^"]+)"([^}]*)\}/g)) {
    const extras = /extra\s*=\s*\[([^\]]*)\]/.exec(m[2])?.[1] ?? "";
    out.push({ name: m[1], extras: [...extras.matchAll(/"([^"]+)"/g)].map((x) => x[1]) });
  }
  return out;
}

/** `key = [ … ]` lists of a TOML table body. */
function uvGroups(body: string): Map<string, UvRef[]> {
  const out = new Map<string, UvRef[]>();
  for (const m of body.matchAll(/^([\w.-]+)\s*=\s*\[([\s\S]*?)^\]/gm)) out.set(m[1], uvRefs(m[2]));
  return out;
}

/**
 * uv.lock with its graph: the project's own blocks (virtual, editable) list what it depends on and
 * its dev groups, every package lists its own dependencies. A package only the dev groups reach is
 * dev; one the project does not list itself is pulled in by another package.
 */
function uvEntries(file: string, text: string): Dependency[] {
  type Block = { name: string; version: string; own: boolean; deps: UvRef[]; extras: Map<string, UvRef[]>; dev: UvRef[] };
  const blocks: Block[] = [];
  for (const raw of text.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const name = /^name\s*=\s*"([^"]+)"/m.exec(raw)?.[1];
    const version = /^version\s*=\s*"([^"]+)"/m.exec(raw)?.[1] ?? "";
    if (!name) continue;
    // The block's own keys come first, then its sub-tables.
    const [head, ...tables] = raw.split(/^(?=\[package\.)/m);
    const deps = uvRefs(/^dependencies\s*=\s*\[([\s\S]*?)^\]/m.exec(head)?.[1] ?? "");
    const table = (title: string) => tables.find((x) => x.startsWith(`[package.${title}]`)) ?? "";
    const optional = uvGroups(table("optional-dependencies"));
    const extras = new Map<string, UvRef[]>();
    const dev: UvRef[] = [...uvGroups(table("dev-dependencies")).values()].flat();
    for (const [group, refs] of optional) (DEV_GROUP.test(group) ? dev.push(...refs) : extras.set(group, refs));
    blocks.push({ name, version, own: !FROM_REGISTRY["uv.lock"](raw), deps, extras, dev });
  }
  const byName = new Map(blocks.map((b) => [b.name, b]));
  const roots = blocks.filter((b) => b.own);
  const reach = (start: UvRef[]) => {
    const seen = new Map<string, Set<string>>();
    const queue = [...start];
    for (let ref = queue.shift(); ref; ref = queue.shift()) {
      const block = byName.get(ref.name);
      const had = seen.get(ref.name);
      const extras = had ?? new Set<string>();
      if (!had) {
        seen.set(ref.name, extras);
        if (block) queue.push(...block.deps);
      }
      for (const extra of ref.extras)
        if (!extras.has(extra)) {
          extras.add(extra);
          queue.push(...(block?.extras.get(extra) ?? []));
        }
    }
    return seen;
  };
  const shipped = reach(roots.flatMap((r) => [...r.deps, ...[...r.extras.values()].flat()]));
  const devOnly = reach(roots.flatMap((r) => r.dev));
  const direct = new Set(roots.flatMap((r) => [...r.deps, ...r.dev, ...[...r.extras.values()].flat()]).map((x) => x.name));
  return blocks
    .filter((b) => !b.own && b.version)
    .map((b) => ({
      ecosystem: "PyPI",
      name: b.name,
      version: b.version,
      dev: roots.length > 0 && !shipped.has(b.name) && devOnly.has(b.name),
      direct: direct.has(b.name),
      directKnown: roots.length > 0,
      file,
    }));
}

function pipfileEntries(file: string, text: string): Dependency[] {
  const data = JSON.parse(text);
  const out: Dependency[] = [];
  for (const [section, dev] of [
    ["default", false],
    ["develop", true],
  ] as const)
    for (const [name, value] of Object.entries<any>(data[section] ?? {})) {
      const version = String(value.version ?? "").replace(/^==/, "");
      if (version) out.push({ ecosystem: "PyPI", name, version, dev, direct: false, file });
    }
  return out;
}

function requirementsEntries(file: string, text: string): Dependency[] {
  const out: Dependency[] = [];
  const dev = /dev|test/i.test(basename(file));
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.split("#")[0].trim();
    const m = /^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.+-]+)/.exec(line);
    if (m) out.push({ ecosystem: "PyPI", name: m[1], version: m[2], dev, direct: true, file });
  }
  return out;
}

function goEntries(file: string, text: string): Dependency[] {
  const out: Dependency[] = [];
  const add = (line: string) => {
    const m = /^\s*([^\s]+)\s+(v[^\s]+)(\s*\/\/\s*indirect)?/.exec(line);
    if (m && m[1] !== "require" && m[1] !== ")")
      out.push({ ecosystem: "Go", name: m[1], version: m[2].replace(/^v/, ""), dev: false, direct: !m[3], file });
  };
  let block = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^require\s*\(/.test(line)) block = true;
    else if (block && /^\)/.test(line)) block = false;
    else if (block) add(line);
    else if (/^require\s+/.test(line)) add(line.replace(/^require\s+/, ""));
  }
  return out;
}

/** Specs of the `GEM` section only: `PATH` and `GIT` list the project's own and checked-out gems. */
function gemEntries(file: string, text: string): Dependency[] {
  const out: Dependency[] = [];
  let section = "";
  let inSpecs = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^\S/.test(line)) {
      section = line.trim();
      inSpecs = false;
      continue;
    }
    if (/^\s{2}specs:\s*$/.test(line)) {
      inSpecs = section === "GEM";
      continue;
    }
    const m = inSpecs ? /^ {4}([A-Za-z0-9_.-]+) \(([^)]+)\)\s*$/.exec(line) : null;
    if (m)
      out.push({ ecosystem: "RubyGems", name: m[1], version: m[2].split("-")[0], dev: false, direct: false, file });
  }
  return out;
}

function composerEntries(file: string, text: string): Dependency[] {
  const data = JSON.parse(text);
  const out: Dependency[] = [];
  for (const [list, dev] of [
    [data.packages ?? [], false],
    [data["packages-dev"] ?? [], true],
  ] as const)
    for (const p of list as any[])
      // A `path` repository is a package of the project itself.
      if (p?.name && p?.version && p.dist?.type !== "path")
        out.push({
          ecosystem: "Packagist",
          name: p.name,
          version: String(p.version).replace(/^v/, ""),
          dev,
          direct: false,
          file,
        });
  return out;
}

/** Parses one lock file; `manifest` is the package.json next to an npm lock file. */
export function parseLockfile(path: string, text: string, manifest?: string): Dependency[] {
  const name = basename(path);
  const direct = npmDirect(manifest);
  switch (name) {
    case "package-lock.json":
    case "npm-shrinkwrap.json":
      return npmEntries(path, text, direct);
    case "pnpm-lock.yaml":
      return pnpmEntries(path, text, direct);
    case "yarn.lock":
      return yarnEntries(path, text, direct);
    case "bun.lock":
      return bunEntries(path, text, direct);
    case "poetry.lock":
      return tomlPackages(path, text, "PyPI");
    case "uv.lock":
      return uvEntries(path, text);
    case "Cargo.lock":
      return tomlPackages(path, text, "crates.io");
    case "Pipfile.lock":
      return pipfileEntries(path, text);
    case "requirements.txt":
      return requirementsEntries(path, text);
    case "go.mod":
      return goEntries(path, text);
    case "Gemfile.lock":
      return gemEntries(path, text);
    case "composer.lock":
      return composerEntries(path, text);
    default:
      return [];
  }
}

/** The package.json for an npm lock file in the same folder. */
export const siblingManifest = (lockPath: string) => join(dirname(lockPath), "package.json");

/** One entry per ecosystem, name and version; dev only if every occurrence is dev. */
export function uniqueDependencies(deps: Dependency[]): Dependency[] {
  const map = new Map<string, Dependency>();
  for (const d of deps) {
    const key = `${d.ecosystem}|${d.name}|${d.version}`;
    const prev = map.get(key);
    if (!prev) map.set(key, { ...d });
    else {
      if (d.file !== prev.file && !prev.files?.includes(d.file)) (prev.files ??= [prev.file]).push(d.file);
      prev.dev = prev.dev && d.dev;
      prev.direct = prev.direct || d.direct;
      prev.directKnown = !!prev.directKnown && !!d.directKnown;
    }
  }
  return [...map.values()];
}
