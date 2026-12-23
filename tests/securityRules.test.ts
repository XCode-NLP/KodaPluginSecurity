import { describe, expect, it } from "vitest";

import {
  AREA_BYTES,
  AREA_FILES,
  STANDARD_AREAS,
  estimateFullCheck,
  focusAreas,
  keyFiles,
  planAreas,
  riskScore,
  splitArea,
} from "../src/shared/areas";
import { parseLockfile, uniqueDependencies } from "../src/shared/lockfiles";
import {
  compactVuln,
  cvss3Score,
  dependencyFinding,
  dependencyImpact,
  fixedVersion,
  type VulnInfo,
} from "../src/shared/osv";
import { detectProfile, isClientFile } from "../src/shared/profile";
import {
  aiFinding,
  auditPrompt,
  groupPrompt,
  uniqueTrace,
  verifyPrompt,
} from "../src/shared/prompts";
import {
  codeAround,
  importsOf,
  outlineOf,
  packagesOf,
  signaturesOf,
} from "../src/shared/related";
import { compareFindings, dedupe, severityFor } from "../src/shared/report";
import { scanFile, scanSupabaseMigrations, type RuleContext } from "../src/shared/rules";
import {
  alignSeverity,
  auditablePaths,
  describeActivity,
  readRange,
  draftModelOf,
  failureKind,
  humanError,
  mergeGroup,
  resolveProjectPath,
  scanInChunks,
  scrubSecrets,
  worthVerifying,
} from "../src/main/scanner";
import { sameProblem } from "../src/main/fix";
import {
  fallbackTitle,
  hasJargon,
  plainTitle,
  plural,
  sentence,
  withoutProcessTalk,
} from "../src/shared/texts";
import type { SourceFile } from "../src/shared/types";
import {
  compareVersions,
  gitignoreMatcher,
  jwtPayload,
  maskSecret,
} from "../src/shared/util";

const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
const jwt = (role: string) =>
  `${b64({ alg: "HS256" })}.${b64({ iss: "supabase", role, ref: "abcdefghijkl" })}.${"s".repeat(43)}`;
const STRIPE = `sk_live_${"A1b2C3d4".repeat(3)}`;
const profile = detectProfile("shop", ["app/page.tsx", "lib/supabase.ts"], {
  "package.json": JSON.stringify({ dependencies: { next: "14.1.0", "@supabase/supabase-js": "2.0.0" } }),
});
const ctx = (ignored: (p: string) => boolean = () => false): RuleContext => ({
  profile,
  isIgnored: ignored,
  mode: "quick",
});
const file = (path: string, text: string, inGit = true): SourceFile => ({ path, text, hash: "h", inGit });

describe("security rules", () => {
  it("detects the stack for the project pill", () => {
    expect(profile.label).toBe("Next.js и Supabase");
    expect(profile.next).toBe(true);
    expect(isClientFile("components/A.tsx", '"use client";\nexport {}', profile)).toBe(true);
    expect(isClientFile("app/api/route.ts", "export async function GET() {}", profile)).toBe(false);
  });

  it("finds a service_role key only when it leaves the server", () => {
    const service = jwt("service_role");
    const browser = scanFile(
      file(".env.local", `NEXT_PUBLIC_SUPABASE_KEY=${service}\n`),
      ctx(() => true),
    );
    expect(browser.findings.map((f) => [f.ruleId, f.severity])).toEqual([["supabase-service-key", "critical"]]);
    const server = scanFile(
      file(".env.local", `SUPABASE_SERVICE_KEY=${service}\n`),
      ctx(() => true),
    );
    expect(server.findings).toEqual([]);
    expect(server.envServerSecret).toBe(true);
    // The anon key is public by design.
    expect(scanFile(file("lib/s.ts", `const k = "${jwt("anon")}"`), ctx()).findings).toEqual([]);
  });

  it("never stores a secret value", () => {
    const { findings } = scanFile(file("src/pay.ts", `const stripe = new Stripe("${STRIPE}");`), ctx());
    expect(findings.map((f) => [f.ruleId, f.severity])).toEqual([["stripe-secret", "critical"]]);
    expect(JSON.stringify(findings)).not.toContain(STRIPE);
    expect(findings[0].evidence.excerpt).toContain("‹секрет скрыт›");
    expect(maskSecret(STRIPE)).toBe(`sk_l…${STRIPE.slice(-4)}`);
  });

  it("keeps adjacent credentials and private key material out of all rule excerpts", () => {
    const privateLine = "cHJpdmF0ZS10ZXN0LW1hdGVyaWFs";
    const source = [
      "const x = '" + STRIPE + "';",
      " ".repeat(194) + "const y = '" + jwt("service_role") + "';",
      "-----BEGIN PRIVATE KEY-----",
      privateLine,
      "-----END PRIVATE KEY-----",
    ].join("\n");
    const findings = scanFile(file("src/config.ts", source), ctx()).findings;
    expect(findings.length).toBeGreaterThan(1);
    const report = JSON.stringify(findings);
    for (const raw of [STRIPE, jwt("service_role"), privateLine]) expect(report).not.toContain(raw);
  });

  it("skips tests, fixtures and placeholders", () => {
    expect(scanFile(file("tests/fixtures/keys.ts", `"${STRIPE}"`), ctx()).findings).toEqual([]);
    expect(scanFile(file("src/a.ts", 'const password = "your-password-here-xxxx"'), ctx()).findings).toEqual([]);
    expect(scanFile(file("src/db.ts", "postgres://user:postgres@localhost:5432/db"), ctx()).findings[0]?.severity).toBe(
      "minor",
    );
  });

  it("flags a public variable that carries a secret", () => {
    const f = file(
      "lib/supabase.ts",
      '"use client";\ncreateClient(url, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_KEY);',
    );
    expect(scanFile(f, ctx()).findings.map((x) => [x.ruleId, x.severity, x.locations[0].startLine])).toEqual([
      ["supabase-service-key", "critical", 2],
    ]);
  });

  it("checks .env against .gitignore", () => {
    const ignored = gitignoreMatcher("node_modules/\n.env*.local\n");
    expect(ignored(".env.local")).toBe(true);
    expect(ignored(".env")).toBe(false);
    expect(ignored("web/.env.production.local")).toBe(true);
    const r = scanFile(file(".env", "DATABASE_URL=postgres://u:Str0ngPassw0rd@db.example.com/app\n"), ctx(ignored));
    expect(r.findings.map((f) => f.ruleId).sort()).toEqual(["db-url", "env-not-ignored"]);
  });

  it("reads an unclosed brace in .gitignore as a plain character", () => {
    const ignored = gitignoreMatcher("dist\nweird{name\n");
    expect(ignored("dist/app.js")).toBe(true);
    expect(ignored("weird{name")).toBe(true);
    expect(ignored("weirdname")).toBe(false);
  });

  it("calls a password to a CI or local base a test one", () => {
    const ci = file(".gitlab-ci.yml", "  DATABASE_URL: postgresql://jarvis:jarvis-test-password@postgres:5432/test\n");
    const [f] = scanFile(ci, ctx()).findings;
    expect(f).toMatchObject({ ruleId: "db-url", severity: "minor" });
    expect(f.human.title).toBe("Пароль от тестовой базы записан в коде");
  });

  it("finds tables without RLS and raises the label when the browser reads them", () => {
    const sql = file(
      "supabase/migrations/1.sql",
      "create table public.orders (id int);\ncreate table profiles (id int);\nalter table profiles enable row level security;\ncreate table auth.x (id int);",
    );
    const r = scanSupabaseMigrations([sql], new Set(["orders"]));
    expect(r.findings.map((f) => [f.ruleId, f.severity, f.human.where])).toEqual([
      ["supabase-rls-off", "critical", "таблица orders"],
    ]);
    expect(r.findings[0].human.title).toBe("Любой может читать и менять таблицу orders");
  });

  it("finds open Firebase rules and CORS with credentials", () => {
    const rules = file("firestore.rules", "match /{doc=**} {\n  allow read, write: if true;\n}");
    expect(scanFile(rules, ctx()).findings[0]).toMatchObject({ ruleId: "firebase-rules-open", severity: "critical" });
    const cors = file("server/app.js", "app.use(cors({ origin: true, credentials: true }));");
    // Without cookie sign-in a foreign site gets nothing: minor until the verifier says otherwise.
    expect(scanFile(cors, ctx()).findings[0]).toMatchObject({
      ruleId: "cors-credentials-any",
      severity: "minor",
      needsVerify: true,
    });
    const withCookies = file(
      "server/app.js",
      "app.use(cookieParser());\napp.use(cors({ origin: true, credentials: true }));",
    );
    expect(scanFile(withCookies, ctx()).findings[0]).toMatchObject({
      ruleId: "cors-credentials-any",
      severity: "critical",
    });
  });

  it("collects hints for the AI without making findings", () => {
    const r = scanFile(
      file("app/api/user/route.ts", "const rows = await db.query(`select * from u where id = ${id}`);"),
      ctx(),
    );
    expect(r.findings).toEqual([]);
    expect(r.hints).toEqual([{ file: "app/api/user/route.ts", line: 1, pattern: "SQL из шаблонной строки" }]);
  });
});

describe("lock files and OSV", () => {
  it("reads npm, pnpm, yarn, poetry and go.mod", () => {
    const manifest = JSON.stringify({ dependencies: { next: "^14" }, devDependencies: { vitest: "1" } });
    const npm = parseLockfile(
      "package-lock.json",
      JSON.stringify({
        packages: {
          "": {},
          "node_modules/next": { version: "14.1.0" },
          "node_modules/vitest": { version: "1.0.0", dev: true },
        },
      }),
      manifest,
    );
    expect(npm.map((d) => [d.name, d.version, d.dev, d.direct])).toEqual([
      ["next", "14.1.0", false, true],
      ["vitest", "1.0.0", true, true],
    ]);
    const pnpm = parseLockfile(
      "pnpm-lock.yaml",
      "lockfileVersion: '9.0'\npackages:\n  next@14.1.0:\n    resolution: {}\n  '@scope/x@1.2.3':\n    resolution: {}\n",
      manifest,
    );
    expect(pnpm.map((d) => `${d.name}@${d.version}`)).toEqual(["next@14.1.0", "@scope/x@1.2.3"]);
    const yarn = parseLockfile(
      "yarn.lock",
      'lodash@^4.17.0, lodash@^4.17.20:\n  version "4.17.20"\n\n"@a/b@npm:^1":\n  version: 1.0.1\n',
    );
    expect(yarn.map((d) => `${d.name}@${d.version}`)).toEqual(["lodash@4.17.20", "@a/b@1.0.1"]);
    const poetry = parseLockfile(
      "poetry.lock",
      '[[package]]\nname = "django"\nversion = "4.2.0"\n\n[[package]]\nname = "pytest"\nversion = "7.0.0"\ncategory = "dev"\n',
    );
    expect(poetry.map((d) => [d.ecosystem, d.name, d.dev])).toEqual([
      ["PyPI", "django", false],
      ["PyPI", "pytest", true],
    ]);
    const go = parseLockfile(
      "go.mod",
      "module x\nrequire (\n  github.com/a/b v1.2.3\n  github.com/c/d v0.1.0 // indirect\n)\n",
    );
    expect(go.map((d) => [d.name, d.version, d.direct])).toEqual([
      ["github.com/a/b", "1.2.3", true],
      ["github.com/c/d", "0.1.0", false],
    ]);
    expect(uniqueDependencies([...npm, ...npm]).length).toBe(2);
  });

  it("keeps the project's own packages away from OSV", () => {
    const npm = parseLockfile(
      "package-lock.json",
      JSON.stringify({
        packages: {
          "": { name: "shop" },
          "packages/internal-ui": { name: "@shop/internal-ui", version: "1.0.0" },
          "node_modules/@shop/internal-ui": { resolved: "packages/internal-ui", link: true },
          "node_modules/from-git": { version: "1.0.0", resolved: "git+ssh://git@example.com/a/b.git#abc" },
          "node_modules/next": { version: "14.1.0", resolved: "https://registry.npmjs.org/next/-/next-14.1.0.tgz" },
        },
      }),
    );
    expect(npm.map((d) => d.name)).toEqual(["next"]);
    const yarn = parseLockfile(
      "yarn.lock",
      '"shop@workspace:.":\n  version: 0.0.0-use.local\n\n"resolve@patch:resolve@npm%3A^1.1.7#~builtin<compat/resolve>":\n  version: 1.22.8\n',
    );
    expect(yarn.map((d) => `${d.name}@${d.version}`)).toEqual(["resolve@1.22.8"]);
    const cargo = parseLockfile(
      "Cargo.lock",
      '[[package]]\nname = "my-app"\nversion = "0.1.0"\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
    );
    expect(cargo.map((d) => d.name)).toEqual(["serde"]);
    const uv = parseLockfile(
      "uv.lock",
      '[[package]]\nname = "my-app"\nversion = "0.1.0"\nsource = { editable = "." }\n\n[[package]]\nname = "django"\nversion = "4.2.0"\nsource = { registry = "https://pypi.org/simple" }\n',
    );
    expect(uv.map((d) => d.name)).toEqual(["django"]);
    const poetry = parseLockfile(
      "poetry.lock",
      '[[package]]\nname = "internal"\nversion = "1.0.0"\n\n[package.source]\ntype = "git"\nurl = "https://example.com/internal.git"\n\n[[package]]\nname = "django"\nversion = "4.2.0"\n',
    );
    expect(poetry.map((d) => d.name)).toEqual(["django"]);
    const gems = parseLockfile(
      "Gemfile.lock",
      "PATH\n  remote: .\n  specs:\n    my_gem (0.1.0)\n\nGEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n",
    );
    expect(gems.map((d) => d.name)).toEqual(["rack"]);
    const composer = parseLockfile(
      "composer.lock",
      JSON.stringify({
        packages: [
          { name: "acme/local", version: "dev-main", dist: { type: "path", url: "../local" } },
          { name: "guzzlehttp/guzzle", version: "7.0.0" },
        ],
      }),
    );
    expect(composer.map((d) => d.name)).toEqual(["guzzlehttp/guzzle"]);
  });

  it("reads bun.lock with URLs, comments and trailing commas", () => {
    const bun = parseLockfile(
      "bun.lock",
      '{\n  // bun lockfile\n  "lockfileVersion": 1,\n  "packages": {\n    "app": ["app@workspace:."],\n    "next": ["next@14.1.0", "https://registry.example.com/next/-/next-14.1.0.tgz", {}, "sha512-x"],\n  },\n}\n',
    );
    expect(bun.map((d) => `${d.name}@${d.version}`)).toEqual(["next@14.1.0"]);
  });

  it("scores CVSS v3 and picks the fixed version", () => {
    expect(cvss3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")).toBe(9.8);
    expect(cvss3Score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")).toBe(6.1);
    const v = compactVuln({
      id: "GHSA-1",
      modified: "2025-01-01",
      severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
      affected: [
        {
          package: { ecosystem: "npm", name: "lodash" },
          ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }],
        },
      ],
    });
    const dep = {
      ecosystem: "npm",
      name: "lodash",
      version: "4.17.20",
      dev: false,
      direct: true,
      file: "package-lock.json",
    };
    expect(fixedVersion([v], dep)).toBe("4.17.21");
    const f = dependencyFinding(dep, [v]);
    expect(f.severity).toBe("critical");
    expect(f.human.title).toBe("В библиотеке lodash есть известные уязвимости");
    expect(dependencyFinding({ ...dep, dev: true }, [v]).severity).toBe("minor");
    // Deep in the tree of another package: a high one is minor, a critical one stays critical.
    const high = { ...v, score: 7.5, label: null };
    const transitive = dependencyFinding({ ...dep, direct: false }, [high]);
    expect(transitive.severity).toBe("minor");
    expect(transitive.human.risk).toContain("подключает другая библиотека");
    expect(f.human.risk).toContain("найдена 1 уязвимость. Её описание открыто, поэтому ею могут");
    expect(dependencyFinding(dep, [v, { ...v, id: "GHSA-2" }]).human.risk).toContain("Их описания открыты");
    expect(dependencyFinding({ ...dep, direct: false }, [{ ...high, score: 9.1 }]).severity).toBe("critical");
    expect(dependencyFinding({ ...dep, direct: true }, [high]).severity).toBe("critical");
    expect(dependencyFinding({ ...dep, direct: true }, [{ ...high, score: 6.1 }]).severity).toBe("minor");
    // Lockfiles that do not tell direct packages from the rest keep a high one critical.
    expect(dependencyFinding({ ...dep, ecosystem: "PyPI", direct: false }, [high]).severity).toBe("critical");
    const labelled = { ...high, score: null, label: "HIGH" };
    expect(dependencyFinding({ ...dep, direct: false }, [labelled]).severity).toBe("minor");
    expect(fixedVersion([v, compactVuln({ id: "undocumented" })], dep)).toBeNull();
    expect(fixedVersion([{ ...v, affected: [{ name: dep.name, ecosystem: "Go", fixed: ["99"] }] }], dep)).toBeNull();
    expect(
      fixedVersion(
        [{ ...v, affected: [{ name: dep.name, ecosystem: dep.ecosystem, fixed: ["5.0.0", "4.17.21"] }] }],
        dep,
      ),
    ).toBe("4.17.21");
    expect(compareVersions("1.10.0", "1.9.9")).toBe(1);
    expect(compareVersions("2.0.0-rc.1", "2.0.0")).toBe(-1);
  });
});

describe("labels and texts", () => {
  it("follows the label table of the spec", () => {
    expect(severityFor("data_leak", "any_user")).toBe("critical");
    expect(severityFor("data_leak", "admin_only")).toBe("minor");
    expect(severityFor("service_abuse", "any_user")).toBe("minor");
    expect(severityFor("info", "admin_only")).toBeNull();
  });

  it("keeps uncertain AI findings out of the critical list and drops rejected ones", () => {
    const c = {
      category: "idor",
      title: "IDOR в заказах",
      file: "app/api/orders/route.ts",
      startLine: 5,
      endLine: 9,
      attacker: "any_user" as const,
      attack: "Меняет id.",
      impact: "data_leak" as const,
      confidence: "high" as const,
    };
    const confirmed = aiFinding(
      c,
      { verdict: "confirmed", reason: "нет фильтра", attacker: "any_user", impact: "data_leak" },
      null,
    )!;
    expect(confirmed.severity).toBe("critical");
    expect(confirmed.human.title).toBe("Можно открыть чужие данные");
    expect(
      aiFinding(c, { verdict: "uncertain", reason: "?", attacker: "any_user", impact: "data_leak" }, null)!.severity,
    ).toBe("minor");
    expect(
      aiFinding(c, { verdict: "rejected", reason: "есть проверка", attacker: "any_user", impact: "data_leak" }, null),
    ).toBeNull();
    expect([confirmed, { ...confirmed, severity: "minor" as const }].sort(compareFindings)[0]).toBe(confirmed);
    expect(dedupe([confirmed, { ...confirmed }])).toHaveLength(1);
    expect(hasJargon("Нет RLS у таблицы")).toBe(true);
    expect(plural(22, "проблема", "проблемы", "проблем")).toBe("проблемы");
    expect(jwtPayload(jwt("service_role"))?.role).toBe("service_role");
  });
});

describe("large files", () => {
  it("checks big files in chunks with real line numbers and finds a secret on a chunk border", async () => {
    const lines = Array.from({ length: 40_000 }, (_, i) => `const line${i} = ${i};`);
    lines[35_000] = `const stripe = "${STRIPE}";`;
    const multi = await scanInChunks(file("src/big.ts", lines.join("\n")), ctx());
    expect(multi.findings.map((f) => [f.ruleId, f.locations[0].startLine])).toEqual([["stripe-secret", 35_001]]);
    // A minified bundle is one long line: the key sits across the 256 KiB border.
    const before = "a".repeat(256 * 1024 - 10);
    const bundle = `${before}"${STRIPE}";${"b".repeat(300 * 1024)}`;
    const single = await scanInChunks(file("dist/app.js", bundle), ctx());
    expect(single.findings.map((f) => [f.ruleId, f.locations[0].startLine])).toEqual([["stripe-secret", 1]]);
    // 40 000 lines and a 550 KiB line take 2–7 s depending on the machine's load.
  }, 20_000);
});

describe("agent activity in plain words", () => {
  it("names reads by project path, searches by query and hides secrets", () => {
    expect(
      describeActivity({ kind: "tool", tool: "read", text: "Read /abs/app/page.tsx" }, "app/page.tsx"),
    ).toMatchObject({ text: "Читает app/page.tsx", kind: "read", specific: true });
    expect(describeActivity({ kind: "tool", tool: "search", text: "grep supabase.from" }, null).text).toBe(
      "Ищет «supabase.from»",
    );
    expect(describeActivity({ kind: "thought", tool: null, text: "long reasoning" }, null).text).toBe(
      "Обдумывает, что проверить дальше",
    );
    expect(describeActivity({ kind: "tool", tool: "search", text: `grep ${STRIPE}` }, null).text).toBe(
      "Ищет «‹секрет скрыт›»",
    );
    // A call that starts without a file never shows «null» or a bare «Читает».
    expect(describeActivity({ kind: "tool", tool: "read", text: "Read null" }, null)).toMatchObject({
      text: "Читает файл",
      specific: false,
    });
    expect(describeActivity({ kind: "tool", tool: "read", text: null }, null).text).toBe("Читает файл");
    expect(describeActivity({ kind: "tool", tool: "search", text: "" }, null).text).toBe("Ищет по проекту");
    expect(describeActivity({ kind: "tool", tool: "read", text: "Read ...x/y/z.ts" }, null).text).toBe(
      "Читает …/x/y/z.ts",
    );
  });

  it("puts the agent CLI's English tool names into words", () => {
    const say = (tool: string, text: string) => describeActivity({ kind: "tool", tool, text }, null);
    expect(say("other", "Complete step")).toMatchObject({ text: "Передаёт результат", specific: false });
    expect(say("execute", "Shell").text).toBe("Запускает команду");
    expect(say("search", "SearchText")).toMatchObject({ text: "Ищет по проекту", specific: false });
    // A real command or query stays as it is.
    expect(say("execute", "git log -3").text).toBe("git log -3");
    expect(say("search", "grep SearchTextService").text).toBe("Ищет «SearchTextService»");
  });

  it("finds the project file behind a title the agent CLI shortened", () => {
    const paths = [
      "src/main/plugins/external/viewHost.ts",
      "src/renderer/visualizations/visualizationView.ts",
      "src/main/viewHost.ts",
      "app/page.tsx",
    ];
    const known = new Map(paths.map((p) => [p, 0]));
    expect(resolveProjectPath(paths, known, "Read ...src/main/plugins/external/viewHost.ts")).toBe(
      "src/main/plugins/external/viewHost.ts",
    );
    expect(resolveProjectPath(paths, known, "Read src//visualizationView.ts")).toBe(
      "src/renderer/visualizations/visualizationView.ts",
    );
    expect(resolveProjectPath(paths, known, "Read /Users/me/shop/app/page.tsx")).toBe("app/page.tsx");
    // Two files end the same way and nothing says which: no guess.
    expect(resolveProjectPath(paths, known, "Read viewHost.ts")).toBeNull();
    expect(resolveProjectPath(paths, known, "Read null")).toBeNull();
  });
});

describe("audit areas", () => {
  const routes = Array.from({ length: 95 }, (_, i) => `app/api/r${String(i).padStart(2, "0")}/route.ts`);
  const paths = [
    ...routes,
    "lib/db.ts",
    "lib/auth.ts",
    "src/server/users.py",
    "README.md",
    "tests/auth.test.ts",
    "dist/bundle.js",
    "public/app.min.js",
  ];

  it("splits big areas and covers code the cartographer left out, without a cap", () => {
    const areas = planAreas({ areas: [{ id: "api", title: "API", files: routes, checklists: ["access"] }] }, paths);
    expect(areas.filter((a) => a.id.startsWith("api")).map((a) => [a.id, a.title, a.files.length])).toEqual([
      // Files of unknown size count as 4 KB each: 20 of them fill an area.
      ["api~1", "API, часть 1", 20],
      ["api~2", "API, часть 2", 20],
      ["api~3", "API, часть 3", 20],
      ["api~4", "API, часть 4", 20],
      ["api~5", "API, часть 5", 15],
    ]);
    const rest = areas.filter((a) => a.id.startsWith("cov:"));
    expect(rest.map((a) => [a.title, a.files])).toEqual([
      ["lib", ["lib/auth.ts", "lib/db.ts"]],
      ["src/server", ["src/server/users.py"]],
    ]);
    expect(rest.every((a) => a.checklists.length === 4)).toBe(true);
    // Every code file is read by some auditor; docs, tests, builds and bundles are not.
    const audited = new Set(areas.flatMap((a) => a.files));
    expect(audited.size).toBe(98);
    for (const skip of ["README.md", "tests/auth.test.ts", "dist/bundle.js", "public/app.min.js"])
      expect(audited.has(skip)).toBe(false);
  });

  it("sizes areas by the bytes of code they carry into the prompt", () => {
    const sizes = new Map(routes.map((r) => [r, 1_000]));
    // Tiny files: the count limit holds.
    const small = planAreas({ areas: [{ id: "api", title: "API", files: routes, checklists: [] }] }, paths, sizes);
    expect(small.filter((a) => a.id.startsWith("api")).map((a) => a.files.length)).toEqual([
      AREA_FILES,
      AREA_FILES,
      15,
    ]);
    // A file bigger than an area gets an area of its own and does not push its neighbours out.
    sizes.set(routes[1], AREA_BYTES * 2);
    sizes.set(routes[2], AREA_BYTES / 2);
    sizes.set(routes[3], AREA_BYTES / 2);
    const big = planAreas(
      { areas: [{ id: "api", title: "API", files: routes.slice(0, 5), checklists: [] }] },
      paths,
      sizes,
    );
    expect(big.filter((a) => a.id.startsWith("api")).map((a) => a.files)).toEqual([
      [routes[0]],
      [routes[1]],
      [routes[2], routes[3]],
      [routes[4]],
    ]);
  });

  it("picks the key files for the cartographer, shallow and small ones", () => {
    const files = [
      "src/main/main.ts",
      "middleware.ts",
      "next.config.mjs",
      "src/lib/utils.ts",
      "tests/auth.test.ts",
      "dist/server.js",
      "src/huge/router.ts",
    ];
    const sizes = new Map([["src/huge/router.ts", 50_000]]);
    expect(keyFiles(files, sizes)).toEqual(["middleware.ts", "next.config.mjs", "src/main/main.ts"]);
  });

  it("halves an area for a retry and estimates the full check", () => {
    const [a, b] = splitArea({ id: "x", title: "X", files: ["1", "2", "3"], checklists: [] })!;
    expect([a.id, a.files, b.id, b.files]).toEqual(["x/a", ["1", "2"], "x/b", ["3"]]);
    expect(splitArea({ id: "y", title: "Y", files: ["1"], checklists: [] })).toBeNull();
    expect(estimateFullCheck(paths, 3)).toEqual({
      areas: 7,
      codeFiles: 98,
      minutes: 10,
      standard: { areas: 7, minutes: 10 },
    });
  });

  it("turns the cartographer's folders into files, each in its most specific area", () => {
    const files = [
      "src/api/users.ts",
      "src/api/admin/roles.ts",
      "src/api/admin/README.md",
      "src/lib/db.ts",
      "firestore.rules",
    ];
    const areas = planAreas(
      {
        areas: [
          { id: "api", title: "API", files: [], paths: ["src/api/"], checklists: [] },
          { id: "admin", title: "Админка", files: [], paths: ["./src/api/admin/**"], checklists: [] },
          { id: "rules", title: "Правила", files: [], paths: ["firestore.rules"], checklists: [] },
        ],
      },
      files,
    );
    expect(areas.map((a) => [a.id, a.files])).toEqual([
      ["api", ["src/api/users.ts"]],
      // Docs in a named folder stay out; a nested folder wins over its parent.
      ["admin", ["src/api/admin/roles.ts"]],
      ["rules", ["firestore.rules"]],
      ["cov:src/lib:1", ["src/lib/db.ts"]],
    ]);
  });

  it("picks the riskiest areas for the standard check", () => {
    const area = (id: string, files: string[]) => ({ id, title: id, files, checklists: [] as never[] });
    const areas = [
      area("docs", ["src/utils/format.ts", "src/utils/dates.ts"]),
      area("orders", ["app/api/orders/route.ts"]),
      ...Array.from({ length: 20 }, (_, i) => area(`ui${i}`, [`src/components/Button${i}.tsx`])),
      area("auth", ["src/lib/auth.ts", "src/lib/session.ts"]),
    ];
    const map = {
      entrypoints: [
        { file: "app/api/orders/route.ts", kind: "http", route: "/api/orders", auth: "none", userData: true },
      ],
    };
    expect(riskScore(map, areas[1])).toBeGreaterThan(riskScore(map, areas.at(-1)!));
    const focus = focusAreas(map, areas);
    expect(focus).toHaveLength(STANDARD_AREAS);
    expect(focus.slice(0, 2).map((a) => a.id)).toEqual(["orders", "auth"]);
    expect(focusAreas(map, areas.slice(0, 3)).map((a) => a.id)).toEqual(["orders", "docs", "ui0"]);
  });

  it("tells what kind of project it is", () => {
    const pkg = (deps: Record<string, string>, extra = "") => ({
      "package.json": `{"dependencies": ${JSON.stringify(deps)}${extra}}`,
    });
    expect(detectProfile("a", ["src/main.ts"], pkg({ electron: "1", vite: "1", react: "1" })).kind).toBe("desktop");
    expect(detectProfile("a", ["app/page.tsx"], pkg({ next: "1" })).kind).toBe("web");
    expect(detectProfile("a", ["App.tsx"], pkg({ expo: "1" })).kind).toBe("mobile");
    expect(detectProfile("a", ["bot.ts"], pkg({ grammy: "1" })).kind).toBe("bot");
    expect(detectProfile("a", ["cli.ts"], pkg({}, ', "bin": {"x": "cli.js"}')).kind).toBe("cli");
    expect(detectProfile("a", ["index.ts"], pkg({})).kind).toBe("library");
  });

  it("adds the desktop checklist and the project kind to an audit of a desktop app", () => {
    const area = { id: "ipc", title: "IPC", files: ["src/main/ipc.ts"], checklists: ["input" as const] };
    const map = { entrypoints: [], dataStores: [], auth: {}, services: [], areas: [area] };
    const desktop = auditPrompt("app", area, map, [], undefined, undefined, "desktop");
    expect(desktop).toContain("[desktop] Десктопное приложение");
    expect(desktop).toContain("Тип проекта: десктопное приложение");
    expect(auditPrompt("app", area, map, [], undefined, undefined, "web")).not.toContain("[desktop]");
  });
});

describe("AI check context and filters", () => {
  it("finds the project files an area imports, in JS, TS and Python", () => {
    const known = new Set([
      "src/lib/db.ts",
      "src/lib/auth/index.ts",
      "src/api/users.ts",
      "lib/util.js",
      "app/models.py",
      "app/__init__.py",
    ]);
    const ts = `import { db } from "../lib/db";\nimport auth from "@/lib/auth";\nconst u = require("../../lib/util.js");\nimport React from "react";`;
    expect(importsOf("src/api/users.ts", ts, known).sort()).toEqual([
      "lib/util.js",
      "src/lib/auth/index.ts",
      "src/lib/db.ts",
    ]);
    expect(importsOf("app/views.py", "from .models import User\nimport os\nfrom . import x", known).sort()).toEqual([
      "app/__init__.py",
      "app/models.py",
    ]);
    // Out of the project or a package: nothing.
    expect(importsOf("a.ts", `import x from "../../outside"`, known)).toEqual([]);
  });

  it("keeps only declarations of related code, with line numbers", () => {
    const text =
      "const x = 1;\nexport async function getUser(id: string) {\n  return db.find(id);\n}\nexport class Repo {\n  async remove(id) {}\n}\ndef check(user):";
    expect(signaturesOf(text)).toEqual([
      "2|export async function getUser(id: string) {",
      "5|export class Repo {",
      "6|async remove(id) {}",
      "8|def check(user):",
    ]);
  });

  it("sends on only candidates worth a verifier", () => {
    const c = { category: "idor", confidence: "medium" } as any;
    expect(worthVerifying(c)).toBe(true);
    expect(worthVerifying({ ...c, confidence: "low" })).toBe(false);
    expect(worthVerifying({ ...c, category: "other" })).toBe(false);
    expect(worthVerifying({ ...c, category: "other", confidence: "high" })).toBe(true);
  });

  it("uses the fast model from the settings only when Koda offers it", () => {
    const models = [
      { modelId: "big", name: "Big Model" },
      { modelId: "flash", name: "Flash" },
    ];
    expect(draftModelOf({ draftModel: "flash" }, models, "big")).toBe("flash");
    expect(draftModelOf({ draftModel: "  FLASH " }, models, "big")).toBe("flash");
    expect(draftModelOf({ draftModel: "Big Model" }, models, "big")).toBeNull();
    expect(draftModelOf({ draftModel: "gone" }, models, "big")).toBeNull();
    expect(draftModelOf({}, models, "big")).toBeNull();
  });

  it("asks one verifier about several candidates of a file, one verdict each", () => {
    const prompt = verifyPrompt(
      [
        { id: "c1", candidate: { title: "A", file: "x.ts" } },
        { id: "c2", candidate: { title: "B", file: "x.ts" } },
      ],
      { path: "x.ts", text: "a\nb", firstLine: 1, whole: true },
    );
    expect(prompt).toContain('{"id":"c1","title":"A","file":"x.ts"}');
    expect(prompt).toContain('{"id":"c2","title":"B","file":"x.ts"}');
    expect(prompt).toContain("Верни вердикт для каждого id, отдельно");
    expect(prompt).toContain('<file path="x.ts">\n1|a\n2|b\n</file>');
  });

  it("gives the auditor the known protections and the declarations around its area", () => {
    const area = { id: "a", title: "Заказы", files: ["src/orders.ts"], checklists: ["access" as const] };
    const map = {
      entrypoints: [],
      dataStores: [],
      auth: {},
      services: [],
      areas: [area],
      protections: [{ kind: "auth_middleware", file: "middleware.ts", note: "все /api" }],
    };
    const prompt = auditPrompt("app", area, map, [], undefined, { inline: [], open: [] }, "web", [
      { path: "src/db.ts", lines: ["3|export function query(sql: string)"] },
    ]);
    expect(prompt).toContain("Защиты, которые уже есть: auth_middleware в middleware.ts (все /api)");
    expect(prompt).toContain('<signatures path="src/db.ts">\n3|export function query(sql: string)\n</signatures>');
    expect(prompt).toContain("В entry укажи, где ввод извне попадает в код");
  });

  it("finds the npm packages a file imports", () => {
    const text = `import express from "express";\nimport { x } from "@nestjs/core/dist/x";\nconst u = require("uuid");\nimport "./local";\nimport("lodash/merge");`;
    expect(packagesOf(text).sort()).toEqual(["@nestjs/core", "express", "lodash", "uuid"]);
  });

  it("leaves migrations out of the audit unless the database rules live in them", () => {
    const paths = [
      "src/app.ts",
      "prisma/migrations-sqlite/1/migration.sql",
      "db/migrate/2_users.rb",
      "supabase/migrations/1.sql",
    ];
    expect(auditablePaths(paths, { services: [] })).toEqual(["src/app.ts"]);
    expect(auditablePaths(paths, { services: ["Supabase"] })).toEqual(paths);
  });

  it("keeps a good title in plain words instead of a generic one", () => {
    expect(plainTitle("Чужой токен открывает чужой аккаунт", "info_leak")).toBe(
      "Чужой ключ доступа открывает чужой аккаунт",
    );
    expect(plainTitle("Токены выдаются без проверки", "info_leak")).toBe("Ключи доступа выдаются без проверки");
    // Still jargon: the generic title of the category.
    expect(plainTitle("XSS в комментариях", "xss")).toBe("На страницу можно подсунуть чужой код");
    expect(plainTitle("", "idor")).toBe("Можно открыть чужие данные");
  });
});

describe("second looks, one cause, plain titles", () => {
  it("names a vague finding by the harm the verifier confirmed", () => {
    // An auditor filed a leak of session keys as «info_leak»: its generic title would understate it.
    expect(plainTitle("Утечка JWT сессии", "info_leak", "account_takeover")).toBe("Можно войти в чужой аккаунт");
    expect(fallbackTitle("info_leak", "info")).toBe("Ошибки показывают лишние детали");
    // A precise category keeps its own title.
    expect(fallbackTitle("xss", "data_leak")).toBe("На страницу можно подсунуть чужой код");
    expect(plainTitle("Чужие заказы по номеру", "idor", "data_leak")).toBe("Чужие заказы по номеру");
  });

  it("asks the second verifier to recheck what the first one confirmed", () => {
    const prompt = verifyPrompt(
      [{ id: "f-1", candidate: { title: "A" } }],
      null,
      undefined,
      "Код сравнивается напрямую",
    );
    expect(prompt).toContain("Это повторная проверка критичной находки");
    expect(prompt).toContain("«Код сравнивается напрямую»");
    expect(verifyPrompt([{ id: "f-1", candidate: { title: "A" } }])).not.toContain("повторная проверка");
  });

  it("gives the grouping step one line per finding and no files to open", () => {
    const prompt = groupPrompt([
      { id: "f-1", title: "A" },
      { id: "f-2", title: "B" },
    ]);
    expect(prompt).toContain('{"id":"f-1","title":"A"}\n{"id":"f-2","title":"B"}');
    expect(prompt).toContain("Файлы не открывай");
  });
});

describe("AI findings after the validation of a real check", () => {
  const c = {
    category: "idor",
    title: "Ключ по номеру устройства",
    file: "src/auth/auth.service.ts",
    startLine: 2373,
    endLine: 2400,
    attacker: "anyone" as const,
    attack: "Подбирает номер устройства.",
    impact: "money" as const,
    confidence: "high" as const,
    fixHint: "требовать секрет устройства",
    related: [{ file: "src/account/account.service.ts", line: 197, role: "upsert" }],
  };

  it("keeps a confirmed attack with preconditions out of the critical list", () => {
    const verdict = {
      verdict: "confirmed" as const,
      reason: "код не подобрать",
      attacker: "anyone" as const,
      impact: "money" as const,
    };
    expect(aiFinding(c, verdict, null)!.severity).toBe("critical");
    const soft = aiFinding(c, { ...verdict, critical: false, criticalReason: "нужен код с экрана жертвы" }, null)!;
    expect(soft.severity).toBe("minor");
    expect(soft.verdict).toBe("confirmed");
    // The reason has a field of its own: the texts step rewrites the summary.
    expect(soft.dev.downgrade).toEqual({ kind: "not_critical", reason: "Нужен код с экрана жертвы." });
    expect(aiFinding(c, { ...verdict, critical: false }, null)!.dev.downgrade?.reason).toBe("Код не подобрать.");
    expect(aiFinding(c, verdict, null)!.dev.downgrade).toBeUndefined();
    expect(verifyPrompt([{ id: "c1", candidate: c }])).toContain("Для confirmed реши critical");
    expect(verifyPrompt([{ id: "c1", candidate: c }], null, undefined, "подтверждено")).toContain("подобрать нельзя");
  });

  it("names each place of an attack path once and gives the auditor's own advice", () => {
    const f = aiFinding(
      c,
      {
        verdict: "confirmed",
        reason: "r",
        attacker: "anyone",
        impact: "money",
        evidence: [
          { file: "src/account/account.service.ts", line: 198, note: "то же место" },
          { file: "src/auth/auth.controller.ts", line: 139, note: "без guard" },
        ],
      },
      null,
    )!;
    expect(f.evidence.trace.map((t) => `${t.file}:${t.line}`)).toEqual([
      "src/account/account.service.ts:197",
      "src/auth/auth.controller.ts:139",
    ]);
    expect(f.dev.fixGuide).toBe("Требовать секрет устройства.");
    expect(aiFinding({ ...c, fixHint: undefined }, null, null)!.dev.fixGuide.length).toBeGreaterThan(20);
    expect(
      uniqueTrace([
        { file: "a", line: 10 },
        { file: "a", line: 40 },
        { file: "b", line: 10 },
      ]),
    ).toHaveLength(3);
    expect(sentence(" добавить лимит ")).toBe("Добавить лимит.");
  });

  it("drops sentences about the course of the check from developer texts", () => {
    expect(
      withoutProcessTalk(
        "GET /metrics открыт без guard (main.ts:122). В этой проверке файл main.ts не открывался, вывод требует подтверждения. Нужен токен.",
      ),
    ).toBe("GET /metrics открыт без guard (main.ts:122). Нужен токен.");
    expect(withoutProcessTalk("Файл не открывался.")).toBe("Файл не открывался.");
  });

  it("hints the grouping step at findings with shared places and one setting", () => {
    const prompt = groupPrompt([{ id: "a" }, { id: "b" }], [["a", "b"]]);
    expect(prompt).toContain("a, b");
    expect(prompt).toContain("пример конфига");
    expect(groupPrompt([{ id: "a" }])).not.toContain("совпадают несколько мест");
  });

  it("maps a big file and shows only the lines around the places of a batch", () => {
    const lines = Array.from({ length: 4000 }, (_, i) => `  const x${i} = ${i};`);
    lines[9] = "export class AuthService {";
    lines[499] = "  getDeviceStatus(code: string) {";
    lines[1999] = "  async verifyAccessToken(token: string): Promise<Token> {";
    lines[2009] = "    if (token) {";
    lines[3499] = "  private async issue(id: string) {";
    const text = lines.join("\n");
    expect(outlineOf(text)).toEqual([
      "10|export class AuthService {",
      "500|getDeviceStatus(code: string) {",
      "2000|async verifyAccessToken(token: string): Promise<Token> {",
      "3500|private async issue(id: string) {",
    ]);
    const code = codeAround("auth.ts", text, [
      { startLine: 500, endLine: 510 },
      { startLine: 3500, endLine: 3500 },
      { startLine: 520 },
    ]);
    expect(code.whole).toBe(false);
    const parts = code.parts!;
    // Two pieces of code; the start, the middle and the end of the file as declarations.
    expect(
      parts.map((p) => ("outline" in p && p.outline ? "outline" : `${(p as { firstLine: number }).firstLine}`)),
    ).toEqual(["outline", "460", "outline", "3460", "outline"]);
    expect((parts[2] as { outline: string[] }).outline).toEqual([
      "2000|async verifyAccessToken(token: string): Promise<Token> {",
    ]);
    const shown = parts.reduce((n, p) => n + ("text" in p ? p.text.split("\n").length : 0), 0);
    expect(shown).toBeLessThan(400);
    const prompt = verifyPrompt([{ id: "c1", candidate: c }], code);
    expect(prompt).toContain("…2000|async verifyAccessToken");
    expect(prompt).toContain("500|  getDeviceStatus(code: string) {");
    expect(prompt).not.toContain("1500|");
  });
});

describe("loop guard and severity after the second real check", () => {
  it("tells apart reads of different parts of a file", () => {
    expect(readRange(JSON.stringify({ file_path: "a.ts", offset: 1310, limit: 70 }))).toBe("limit=70,offset=1310");
    expect(readRange('{"path":"a.ts","start_line":10,"end_line":80}')).toBe("end_line=80,start_line=10");
    // The input is cut to 300 characters; the numbers before the cut still count.
    expect(readRange('{"file_path":"a.ts","offset":5,"lim')).toBe("offset=5");
    expect(readRange(JSON.stringify({ file_path: "a.ts" }))).toBeNull();
    // The Koda CLI sends no input for a read, only where it starts.
    expect(readRange(JSON.stringify({ locations: [{ path: "/p/a.ts", line: 1310 }] }))).toBe("line=1310");
    expect(readRange(JSON.stringify({ locations: [{ path: "/p/a.ts" }] }))).toBeNull();
    expect(readRange(undefined)).toBeNull();
  });

  const finding = (id: string, severity: "critical" | "minor", extra: object = {}) =>
    ({
      id,
      severity,
      verdict: "confirmed",
      impact: "account_takeover",
      attacker: "anyone",
      dev: { summary: "", references: [], fixGuide: "" },
      ...extra,
    }) as any;

  it("gives one attack on the same conditions one severity", () => {
    const support = finding("f-support", "critical");
    const admin = finding("f-admin", "minor", {
      dev: { summary: "", references: [], fixGuide: "", downgrade: { kind: "not_critical", reason: "Нужен пароль." } },
    });
    alignSeverity([support, admin], { ids: ["f-support", "f-admin"], critical: true, reason: "Перебор без лимита" });
    expect([support.severity, admin.severity]).toEqual(["critical", "critical"]);
    expect(admin.dev.downgrade).toBeUndefined();

    const a = finding("f-a", "critical");
    const b = finding("f-b", "minor");
    alignSeverity([a, b], { ids: ["f-a", "f-b"], critical: false, reason: "нужен длинный пароль" });
    expect(a.severity).toBe("minor");
    expect(a.dev.downgrade).toEqual({ kind: "not_critical", reason: "Нужен длинный пароль." });
  });

  it("raises only confirmed findings whose harm allows it", () => {
    const a = finding("f-a", "critical");
    const unsure = finding("f-u", "minor", { verdict: "uncertain" });
    const info = finding("f-i", "minor", { impact: "info" });
    alignSeverity([a, unsure, info], { ids: ["f-a", "f-u", "f-i"], critical: true, reason: "-" });
    expect([unsure.severity, info.severity]).toEqual(["minor", "minor"]);
  });

  it("never shows a doubted finding as critical after grouping", () => {
    // From a real check: the second look doubted «anyone uses the paid search» at one place; another
    // place of the same cause was confirmed for signed-in users; the group came out critical and confirmed
    // with the doubt still on its card.
    const at = (line: number) => [{ file: "src/server.py", startLine: line, endLine: line }];
    const doubted = finding("f-d", "minor", {
      verdict: "uncertain",
      impact: "service_abuse",
      locations: at(1971),
      evidence: { excerpt: "", trace: [] },
      dev: {
        summary: "",
        references: [],
        fixGuide: "",
        downgrade: { kind: "doubted", reason: "Нужна секция в конфиге." },
      },
    });
    const user = finding("f-u", "minor", {
      impact: "service_abuse",
      attacker: "any_user",
      locations: at(1905),
      evidence: { excerpt: "", trace: [] },
    });
    expect(mergeGroup([doubted, user])).toEqual([doubted]);
    expect(user).toMatchObject({ severity: "minor", verdict: "confirmed", attacker: "any_user" });
    expect(user.locations.map((l: any) => l.startLine)).toEqual([1905, 1971]);

    // Alignment leaves a doubted finding as it is, even one that ended up confirmed.
    const odd = finding("f-o", "minor", {
      impact: "service_abuse",
      dev: { summary: "", references: [], fixGuide: "", downgrade: { kind: "doubted", reason: "-" } },
    });
    const paid = finding("f-p", "critical", { impact: "service_abuse" });
    alignSeverity([odd, paid], { ids: ["f-o", "f-p"], critical: true, reason: "одна атака" });
    expect(odd.severity).toBe("minor");
  });

  it("keeps paid work open to anyone critical whatever the verifier says about the gain", () => {
    // On a real check the verifier softened open paid search: «the bill is limited and a quota fixes it».
    const search = {
      category: "auth_missing",
      title: "Любой тратит платный поиск",
      file: "src/server.py",
      startLine: 1905,
      endLine: 1930,
      attacker: "anyone" as const,
      attack: "Шлёт запрос без ключа.",
      impact: "service_abuse" as const,
      confidence: "high" as const,
    };
    const verdict = {
      verdict: "confirmed" as const,
      reason: "Маршрут без авторизации подставляет серверный ключ",
      attacker: "anyone" as const,
      impact: "service_abuse" as const,
      critical: false,
      criticalReason: "ущерб ограничен счётом и снимается квотой",
    };
    const kept = aiFinding(search, verdict, null)!;
    expect(kept.severity).toBe("critical");
    expect(kept.dev.downgrade).toBeUndefined();
    // Once the attack needs an account, the verifier's word counts again.
    expect(aiFinding(search, { ...verdict, attacker: "any_user" }, null)!.severity).toBe("minor");
    expect(aiFinding(search, { ...verdict, impact: "money" }, null)!.severity).toBe("minor");

    const paid = finding("f-paid", "critical", { impact: "service_abuse" });
    const other = finding("f-other", "minor", { impact: "service_abuse" });
    alignSeverity([paid, other], { ids: ["f-paid", "f-other"], critical: false, reason: "выгода мала" });
    expect(paid.severity).toBe("critical");
    expect(paid.dev.downgrade).toBeUndefined();

    // Every prompt that decides critical says the owner's bill is real money.
    const rule = /платной моделью, поиском или другим платным сервисом/;
    expect(verifyPrompt([{ id: "c1", candidate: search }])).toMatch(rule);
    expect(verifyPrompt([{ id: "c1", candidate: search }], null, undefined, "подтверждено")).toMatch(rule);
    expect(groupPrompt([{ id: "c1" }])).toMatch(rule);
  });
});

describe("recheck matching", () => {
  const at = (ruleId: string, fingerprint: string, file: string, secretHash?: string) =>
    ({ ruleId, fingerprint, secretHash, locations: [{ file, startLine: 1 }] }) as any;

  it("keeps a reformatted config problem open and lets a moved secret follow its value", () => {
    const cors = at("cors-credentials-any", "a1", "server.ts");
    expect(sameProblem(cors, at("cors-credentials-any", "a1", "server.ts"))).toBe(true);
    // The line was reformatted: another fingerprint, the same rule in the same file.
    expect(sameProblem(cors, at("cors-credentials-any", "b2", "server.ts"))).toBe(true);
    expect(sameProblem(cors, at("cors-credentials-any", "b2", "other.ts"))).toBe(false);
    expect(sameProblem(cors, at("frame-headers-missing", "a1", "server.ts"))).toBe(false);
    // A second reported place of the same rule in that file has its own finding and recheck.
    expect(sameProblem(cors, at("cors-credentials-any", "c3", "server.ts"), new Set(["c3"]))).toBe(false);

    const key = at("stripe-secret", "s1", "pay.ts", "h1");
    expect(sameProblem(key, at("stripe-secret", "s2", "lib/stripe.ts", "h1"))).toBe(true);
    // A rotated key in the same file is a new value, not the reported one.
    expect(sameProblem(key, at("stripe-secret", "s3", "pay.ts", "h2"))).toBe(false);
  });
});

describe("agent output scrubbing", () => {
  it("masks every secret shape the rules find and keeps the rest readable", () => {
    // Built from parts so the repository itself carries no secret-shaped strings.
    const secrets = [
      "sk_" + "test_" + "Ab1".repeat(8),
      "glpat" + "-" + "x1Y2".repeat(6),
      "AI" + "za" + "Q".repeat(35),
      "1234567890" + ":" + "A".repeat(35),
      "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIE" + "q".repeat(40) + "\n-----END RSA " + "PRIVATE KEY-----",
    ];
    const scrubbed = scrubSecrets({
      reason: `Ключи: ${secrets.join(" , ")}`,
      steps: ["Смени пароль в postgres://app:" + "hunter2" + "@db.internal:5432/shop"],
    }) as { reason: string; steps: string[] };
    for (const secret of secrets) expect(scrubbed.reason).not.toContain(secret);
    expect(scrubbed.reason.match(/‹секрет скрыт›/g)).toHaveLength(secrets.length);
    expect(scrubbed.steps[0]).toBe("Смени пароль в postgres://app:‹секрет скрыт›@db.internal:5432/shop");
    expect(scrubSecrets({ text: 'Ключ "в кавычках" и \\ слэш' })).toEqual({ text: 'Ключ "в кавычках" и \\ слэш' });
  });
});

describe("after the full check of a FastAPI gateway", () => {
  const vuln = (id: string, summary: string, score: number): VulnInfo => ({
    id,
    modified: "",
    summary,
    score,
    label: null,
    aliases: [],
    affected: [{ ecosystem: "PyPI", name: "x", fixed: ["9.9.9"] }],
  });
  const UV_LOCK = `version = 1

[[package]]
name = "fastapi"
version = "0.1.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "starlette" },
]

[[package]]
name = "gateway"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "fastapi" },
    { name = "redis", extra = ["hiredis"] },
]

[package.optional-dependencies]
dev = [
    { name = "pre-commit" },
]

[package.metadata]
requires-dist = [
    { name = "pre-commit", marker = "extra == 'dev'" },
]

[[package]]
name = "hiredis"
version = "3.0.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "pre-commit"
version = "4.3.0"
source = { registry = "https://pypi.org/simple" }
dependencies = [
    { name = "virtualenv" },
]

[[package]]
name = "redis"
version = "7.1.0"
source = { registry = "https://pypi.org/simple" }

[package.optional-dependencies]
hiredis = [
    { name = "hiredis" },
]

[[package]]
name = "starlette"
version = "0.47.3"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "virtualenv"
version = "20.38.0"
source = { registry = "https://pypi.org/simple" }
`;

  it("tells dev-only and pulled-in packages apart in uv.lock", () => {
    const deps = Object.fromEntries(parseLockfile("uv.lock", UV_LOCK).map((d) => [d.name, d]));
    expect(Object.keys(deps).sort()).toEqual(["fastapi", "hiredis", "pre-commit", "redis", "starlette", "virtualenv"]);
    expect(deps.fastapi).toMatchObject({ dev: false, direct: true, directKnown: true });
    expect(deps.starlette).toMatchObject({ dev: false, direct: false });
    // An extra the project asks for is shipped too.
    expect(deps.hiredis).toMatchObject({ dev: false, direct: false });
    expect(deps["pre-commit"]).toMatchObject({ dev: true, direct: true });
    expect(deps.virtualenv).toMatchObject({ dev: true, direct: false });
  });

  it("rates a library by what its vulnerabilities give and how the project gets it", () => {
    const deps = Object.fromEntries(parseLockfile("uv.lock", UV_LOCK).map((d) => [d.name, d]));
    const rce = vuln("GHSA-1", "Arbitrary code execution in the Trainer class", 7.8);
    const dos = vuln("GHSA-2", "orjson does not limit recursion for deeply nested JSON documents", 7.5);
    // A direct one with a high code execution: critical.
    expect(dependencyFinding(deps.fastapi, [rce])).toMatchObject({ severity: "critical", impact: "code_exec" });
    // A denial of service is never critical, even a direct one.
    expect(dependencyFinding(deps.fastapi, [dos])).toMatchObject({ severity: "minor", impact: "dos" });
    // Pulled in by another package: a high one is minor, a critical one stays critical.
    expect(dependencyFinding(deps.starlette, [rce]).severity).toBe("minor");
    expect(dependencyFinding(deps.starlette, [vuln("GHSA-3", "Authentication bypass", 9.1)])).toMatchObject({
      severity: "critical",
      impact: "account_takeover",
    });
    // Installed only by developers: minor whatever it is.
    expect(dependencyFinding(deps.virtualenv, [rce]).severity).toBe("minor");
    // A summary that names no known kind claims no impact and keeps the severity by score.
    expect(dependencyImpact([vuln("GHSA-4", "Vulnerable OpenSSL included in cryptography wheels", 7.5)])).toBe("info");
    expect(
      dependencyFinding(deps.fastapi, [vuln("GHSA-4", "Vulnerable OpenSSL included in wheels", 7.5)]).severity,
    ).toBe("critical");
  });

  it("does not take sample values in docs and examples for secrets", () => {
    const sample = file(
      ".env-example",
      "# RabbitMQ — amqp://user:pass@host:5672/vhost\nRABBITMQ_URL=amqp://xcode:change-this-password@localhost:5672/xcode\n",
    );
    expect(scanFile(sample, ctx()).findings).toEqual([]);
    const docs = file("AGENTS.md", "| `RABBITMQ_URL` | No | `amqp://user:pass@host:5672/vhost` |\n");
    expect(scanFile(docs, ctx()).findings).toEqual([]);
    const config = file("resources/configs/billing-example.yaml", "master_key: sk-master-change-this-in-production\n");
    expect(scanFile(config, ctx()).findings).toEqual([]);
    // A real-looking value is still found.
    const real = file("config.yaml", "url: postgres://app:Xk29fLq8Zr7Tn4@db.internal:5432/shop\n");
    expect(scanFile(real, ctx()).findings.map((f) => f.ruleId)).toEqual(["db-url"]);
  });

  it("tells a failure of the model service from the task's own", () => {
    const refused = new Error("Connection error.: fetch failed: connect ECONNREFUSED 136.234.75.38:443");
    expect(failureKind(refused)).toBe("service");
    expect(humanError(refused)).toBe("сервис модели не отвечал");
    const session = new Error('Request "session/new" timed out after 30000ms');
    expect(failureKind(session)).toBe("service");
    expect(humanError(session)).toBe("агент ИИ не запустился");
    const tooBig = new Error("Context limit exceeded: 28238 input + 8192 output reserve > 30000.");
    expect(failureKind(tooBig)).toBe("too_big");
    expect(humanError(tooBig)).toBe("код не поместился в контекст модели");
    expect(failureKind(new Error("The agent did nothing for 300 s"))).toBe("task");
    expect(failureKind(new Error("Ответ не прошёл проверку схемы"))).toBe("task");
  });
});
