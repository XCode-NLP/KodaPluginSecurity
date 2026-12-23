/** Labels, deduplication, ordering and counters of findings. */
import type { Attacker, Finding, Impact, Scan, Severity } from "./types";

const CRITICAL_IMPACTS: Impact[] = ["code_exec", "account_takeover", "data_leak", "data_change", "money"];

/** The label table: what the attacker gets × who can attack. null = not shown. */
export function severityFor(impact: Impact, attacker: Attacker): Severity | null {
  const outsider = attacker === "anyone" || attacker === "any_user";
  if (CRITICAL_IMPACTS.includes(impact)) return outsider ? "critical" : "minor";
  if (impact === "service_abuse") return attacker === "anyone" ? "critical" : "minor";
  return outsider ? "minor" : null;
}

/**
 * Anyone, without an account, spending what the owner pays for: no verifier's «gains little» makes it
 * minor. On a real check a verifier softened open paid search because «a quota fixes it», though the
 * project had no quota; the precondition that would excuse it already shows in the attacker.
 */
export function keepsCritical(impact: Impact, attacker: Attacker): boolean {
  return impact === "service_abuse" && attacker === "anyone";
}

const IMPACT_ORDER: Impact[] = [
  "code_exec",
  "account_takeover",
  "data_leak",
  "money",
  "data_change",
  "service_abuse",
  "info",
  "dos",
];
const ATTACKER_ORDER: Attacker[] = ["anyone", "any_user", "admin_only", "local"];

export function compareFindings(a: Finding, b: Finding): number {
  if (a.severity !== b.severity) return a.severity === "critical" ? -1 : 1;
  const i = IMPACT_ORDER.indexOf(a.impact) - IMPACT_ORDER.indexOf(b.impact);
  if (i) return i;
  const t = ATTACKER_ORDER.indexOf(a.attacker) - ATTACKER_ORDER.indexOf(b.attacker);
  if (t) return t;
  // Uncertain ones go after confirmed ones of the same weight.
  return Number(a.verdict === "uncertain") - Number(b.verdict === "uncertain");
}

const overlaps = (a: Finding, b: Finding) =>
  a.locations.some((x) =>
    b.locations.some((y) => x.file === y.file && x.startLine <= y.endLine + 2 && y.startLine <= x.endLine + 2),
  );

const COMPATIBLE: Record<string, string[]> = {
  secret_exposure: ["secret_exposure"],
  rls: ["rls", "idor", "broken_access", "missing_auth"],
  weak_auth: ["weak_auth", "missing_auth"],
  csrf: ["csrf"],
};

/**
 * Same fingerprint → one finding. An AI finding overlapping a rule finding of a compatible
 * category is merged into it: the rule evidence stays, the stricter label and the attack path win.
 * Same rule in many files of one kind (rate limit etc.) is not merged here: rules already report once per place.
 */
export function dedupe(findings: Finding[]): Finding[] {
  const byPrint = new Map<string, Finding>();
  for (const f of findings) {
    const prev = byPrint.get(f.fingerprint);
    if (!prev) byPrint.set(f.fingerprint, f);
    else if (f.severity === "critical" && prev.severity !== "critical") byPrint.set(f.fingerprint, f);
  }
  const rules = [...byPrint.values()].filter((f) => f.source === "rule");
  const out = [...rules];
  for (const f of byPrint.values()) {
    if (f.source === "rule") continue;
    const target = rules.find(
      (r) => overlaps(r, f) && (COMPATIBLE[r.category]?.includes(f.category) || r.category === f.category),
    );
    if (!target) {
      out.push(f);
      continue;
    }
    if (f.severity === "critical") target.severity = "critical";
    target.dev.attack = target.dev.attack ?? f.dev.attack;
    target.evidence.trace.push(...f.evidence.trace);
    if (target.verdict === "uncertain" && f.verdict === "confirmed") target.verdict = "confirmed";
  }
  return out;
}

export function countFindings(findings: Finding[], passed: number): Scan["counts"] {
  const visible = findings.filter((f) => f.status !== "dismissed");
  return {
    critical: visible.filter((f) => f.severity === "critical" && f.status !== "fixed").length,
    minor: visible.filter((f) => f.severity === "minor" && f.status !== "fixed").length,
    passed,
    dismissed: findings.length - visible.length,
  };
}

/** Applies «Это не проблема» from earlier scans. */
export function applyDismissed(findings: Finding[], dismissed: Record<string, { reason: string; at: number }>): void {
  for (const f of findings) {
    const d = dismissed[f.fingerprint];
    if (d) {
      f.status = "dismissed";
      f.dismissed = d;
    }
  }
}
