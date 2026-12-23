/**
 * OSV.dev records → dependency findings.
 * API: https://google.github.io/osv.dev/post-v1-querybatch/ and /get-v1-vulns/.
 */
import { ruleFinding } from "./rules";
import { plural } from "./texts";
import type { Dependency, Finding, Impact } from "./types";
import { compareVersions } from "./util";

export const OSV_BATCH = "https://api.osv.dev/v1/querybatch";
export const OSV_VULN = "https://api.osv.dev/v1/vulns/";
/** The docs do not state a batch limit; 500 is a conservative chunk. */
export const OSV_CHUNK = 500;

/** Compact record kept in the cache. */
export interface VulnInfo {
  id: string;
  modified: string;
  summary: string;
  score: number | null;
  label: string | null;
  aliases: string[];
  /** Ranges per package: introduced/fixed events. */
  affected: Array<{ ecosystem: string; name: string; fixed: string[] }>;
}

const WEIGHTS: Record<string, Record<string, number>> = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  C: { H: 0.56, L: 0.22, N: 0 },
  I: { H: 0.56, L: 0.22, N: 0 },
  A: { H: 0.56, L: 0.22, N: 0 },
};

const roundUp = (x: number) => {
  const i = Math.round(x * 100000);
  return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10;
};

/** CVSS v3.x base score from a vector string, or null. */
export function cvss3Score(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//.test(vector)) return null;
  const m: Record<string, string> = {};
  for (const part of vector.split("/").slice(1)) {
    const [k, v] = part.split(":");
    m[k] = v;
  }
  const scopeChanged = m.S === "C";
  const pr = { N: 0.85, L: scopeChanged ? 0.68 : 0.62, H: scopeChanged ? 0.5 : 0.27 }[m.PR as "N" | "L" | "H"];
  const av = WEIGHTS.AV[m.AV],
    ac = WEIGHTS.AC[m.AC],
    ui = WEIGHTS.UI[m.UI],
    c = WEIGHTS.C[m.C],
    i = WEIGHTS.I[m.I],
    a = WEIGHTS.A[m.A];
  if ([pr, av, ac, ui, c, i, a].some((x) => x === undefined)) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = scopeChanged ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av * ac * pr * ui;
  return scopeChanged
    ? roundUp(Math.min(1.08 * (impact + exploitability), 10))
    : roundUp(Math.min(impact + exploitability, 10));
}

/** Reduces a full OSV record to what the plugin needs. */
export function compactVuln(record: any): VulnInfo {
  const severities: any[] = [
    ...(record.severity ?? []),
    ...(record.affected ?? []).flatMap((a: any) => a.severity ?? []),
  ];
  let score: number | null = null;
  for (const s of severities) {
    const v = typeof s?.score === "string" ? cvss3Score(s.score) : null;
    if (v !== null && (score === null || v > score)) score = v;
  }
  let label: string | null = null;
  for (const a of record.affected ?? []) {
    const l = a.ecosystem_specific?.severity ?? a.database_specific?.severity;
    if (typeof l === "string") label = l.toUpperCase();
  }
  if (!label && typeof record.database_specific?.severity === "string")
    label = record.database_specific.severity.toUpperCase();
  return {
    id: String(record.id),
    modified: String(record.modified ?? ""),
    summary: String(record.summary ?? record.details ?? "").slice(0, 300),
    score,
    label,
    aliases: (record.aliases ?? []).slice(0, 5),
    affected: (record.affected ?? []).map((a: any) => ({
      ecosystem: String(a.package?.ecosystem ?? ""),
      name: String(a.package?.name ?? ""),
      fixed: (a.ranges ?? [])
        .filter((r: any) => r.type !== "GIT")
        .flatMap((r: any) => (r.events ?? []).filter((e: any) => e.fixed).map((e: any) => String(e.fixed))),
    })),
  };
}

/** High or critical by score (≥ 7.0) or by the database label. */
export function isHigh(v: VulnInfo): boolean {
  return vulnScore(v) >= 7;
}

const LABEL_SCORES: Record<string, number> = { CRITICAL: 9, HIGH: 7, MODERATE: 5, MEDIUM: 5, LOW: 3 };

/** CVSS base score, or the lower bound of the database label when there is no vector. */
export function vulnScore(v: VulnInfo): number {
  if (v.score !== null) return v.score;
  return (v.label && LABEL_SCORES[v.label]) || 0;
}

/**
 * Critical means «fix before publishing», so a known vulnerability alone is not enough: it is a
 * shipped (not dev) package with a critical vulnerability, or one the project uses directly with
 * a high one. A high one deep in the tree of another package is usually out of reach of the
 * project's own code: it is reported, but as minor.
 */
export function dependencySeverity(dep: Dependency, vulns: VulnInfo[]): "critical" | "minor" {
  if (dep.dev) return "minor";
  const serious = seriousVulns(dep, vulns);
  // A denial of service is never critical in the label table, a library's one is no exception.
  return serious.length && dependencyImpact(serious) !== "dos" ? "critical" : "minor";
}

/** The vulnerabilities that make a package critical: critical ones, or high ones of a direct dependency. */
function seriousVulns(dep: Dependency, vulns: VulnInfo[]): VulnInfo[] {
  return vulns.filter((v) => vulnScore(v) >= 9 || (!isTransitive(dep) && vulnScore(v) >= 7));
}

/**
 * Pulled in by another package. npm lockfiles (with package.json beside), go.sum and uv.lock tell
 * it; other lockfiles mark every package as not direct, so there it stays unknown and counts as direct.
 */
function isTransitive(dep: Dependency): boolean {
  return (dep.ecosystem === "npm" || dep.ecosystem === "Go" || !!dep.directKnown) && !dep.direct;
}

/** What an attacker gets from a vulnerability, by its summary; most dangerous first. */
const VULN_IMPACTS: Array<[Impact, RegExp]> = [
  [
    "code_exec",
    /remote code execution|\bRCE\b|arbitrary code|code execution|(?:code|command|template|shell) injection|deserializ|prototype pollution/i,
  ],
  [
    "account_takeover",
    /(?:auth\w*|signature|verification|access control) bypass|bypass(?:es)? (?:auth|signature|verification)|spoof|impersonat|privilege escalation|session fixation|forger|certificate|\bCAs?\b|man.in.the.middle|\bMITM\b/i,
  ],
  [
    "data_change",
    /arbitrary file (?:write|overwrite|deletion)|file overwrite|(?:sql|nosql) injection|request smuggling|parameter smuggling|cache poisoning|cross.site scripting|\bXSS\b/i,
  ],
  [
    "data_leak",
    /file read|path traversal|directory traversal|information (?:disclosure|exposure)|exposes|leak(?:s|age)? (?:of )?(?:secret|credential|token|header|cookie|data)|SSRF|server.side request forgery|oracle|open redirect/i,
  ],
  [
    "dos",
    /denial of service|\bDoS\b|ReDoS|infinite loop|exhaust|recursion|quadratic|O\(n\^?2\)|memory (?:leak|consumption)|reference leak|decompression bomb|zip bomb|block(?:s)? indefinitely|hang|crash|uncontrolled resource/i,
  ],
];

/**
 * The impact of a package's vulnerabilities: the worst one any of them gives. A summary that names
 * none of the known kinds says nothing: such a package keeps its severity by score, with no impact
 * claimed for it.
 */
export function dependencyImpact(vulns: VulnInfo[]): Impact {
  const kinds = vulns.map((v) => VULN_IMPACTS.find(([, re]) => re.test(v.summary))?.[0] ?? "info");
  if (kinds.includes("info") && kinds.every((k) => k === "info" || k === "dos")) return "info";
  return VULN_IMPACTS.map(([impact]) => impact).find((impact) => kinds.includes(impact)) ?? "info";
}

/** Smallest fixed version greater than the installed one for this package. */
export function fixedVersion(vulns: VulnInfo[], dep: Dependency): string | null {
  let best: string | null = null;
  for (const v of vulns) {
    const fixes = v.affected
      .filter((a) => a.ecosystem === dep.ecosystem && a.name === dep.name)
      .flatMap((a) => a.fixed)
      .filter((version) => compareVersions(version, dep.version) > 0)
      .sort(compareVersions);
    if (!fixes.length) return null;
    if (best === null || compareVersions(fixes[0], best) > 0) best = fixes[0];
  }
  return best;
}

/** One finding per package, not per vulnerability. */
export function dependencyFinding(dep: Dependency, vulns: VulnInfo[], fixed = fixedVersion(vulns, dep)): Finding {
  const severity = dependencySeverity(dep, vulns);
  const count = vulns.length;
  const found = `${plural(count, "найдена", "найдены", "найдено")} ${count} ${plural(count, "уязвимость", "уязвимости", "уязвимостей")}`;
  const finding = ruleFinding({
    ruleId: "vulnerable-dependency",
    category: "dependency",
    severity,
    impact: dependencyImpact(seriousVulns(dep, vulns).length ? seriousVulns(dep, vulns) : vulns),
    file: dep.file,
    line: 1,
    label: `${dep.name} ${dep.version}`,
    snippet: `${dep.ecosystem}:${dep.name}@${dep.version}`,
    vars: {
      name: dep.name,
      version: dep.version,
      fixed: fixed ?? "",
      vulns: found,
      known:
        count === 1
          ? "Её описание открыто, поэтому ею могут воспользоваться."
          : "Их описания открыты, поэтому ими могут воспользоваться.",
    },
    summary: `${dep.ecosystem} ${dep.name}@${dep.version}${dep.dev ? " (dev)" : ""}: ${vulns
      .map((v) => `${v.id}${v.score !== null ? ` CVSS ${v.score}` : v.label ? ` ${v.label}` : ""}`)
      .join(", ")}.${fixed ? ` Исправлено в ${fixed}.` : " Версия с исправлениями для всех записей не подтверждена."}`,
  });
  if (isTransitive(dep))
    finding.human.risk = `В версии ${dep.version} ${found}. Её подключает другая библиотека, а не сам проект, поэтому до уязвимого кода сложнее добраться.`;
  if (!fixed)
    finding.human.aiWillDo = `Общая исправленная версия не подтверждена. Подберёт замену для ${dep.name} или обойдёт уязвимое место в коде.`;
  finding.dev.references = vulns.map((v) => `https://osv.dev/vulnerability/${v.id}`).slice(0, 10);
  // What each vulnerability is about: the verifier decides by it whether the project uses the weak spot.
  finding.dev.attack = vulns
    .map((v) => `${v.id}: ${v.summary}`.trim())
    .join("; ")
    .slice(0, 1500);
  finding.locations = (dep.files ?? [dep.file]).map((file) => ({ ...finding.locations[0], file }));
  finding.dependency = {
    files: dep.files,
    ecosystem: dep.ecosystem,
    name: dep.name,
    version: dep.version,
    fixedIn: fixed,
    vulnIds: vulns.map((v) => v.id),
    dev: dep.dev,
    file: dep.file,
  };
  return finding;
}

export function osvQuery(dep: Dependency) {
  return { package: { name: dep.name, ecosystem: dep.ecosystem }, version: dep.version };
}
