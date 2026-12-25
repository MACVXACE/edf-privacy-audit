// Credibility guard: no compliance/certification overclaims in user-facing text, and the site's published
// numbers are computed from bundled JSON, never typed into the UI source.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const REPO = join(__dirname, "..", "..");
const BANNED = /\bHIPAA\b|\bcompliant\b|\bcompliance\b|\bcertif(?:ied|ication|icate)\b|\bguarantee[sd]?\b/i;
const NEGATION = /\b(not|never|no|removed|without)\b/i;

function walk(d: string): string[] {
  if (!existsSync(d)) return [];
  return readdirSync(d).flatMap((n) => {
    const p = join(d, n);
    return statSync(p).isDirectory() ? (n === "node_modules" || n === "data" ? [] : walk(p)) : [p];
  });
}

const TARGETS = [
  "README.md", "CHANGELOG.md", "action.yml", "pyproject.toml", "docs/api.md",
  ...walk(join(REPO, "web", "src")).map((p) => p.replace(REPO + "/", "")),
  ...walk(join(REPO, "web", "dist")).map((p) => p.replace(REPO + "/", "")),
];

describe("no overclaims", () => {
  for (const t of TARGETS) {
    it(t, () => {
      const text = readFileSync(join(REPO, t), "utf8");
      const bad = text.split(/(?<=[.!?\n])\s+/).filter((s) => BANNED.test(s) && !NEGATION.test(s));
      expect(bad.map((s) => s.slice(0, 160))).toEqual([]);
    });
  }
});

describe("UI source does not hard-code published numbers", () => {
  const ui = walk(join(REPO, "web", "src", "ui")).map((p) => readFileSync(p, "utf8")).join("\n");
  for (const n of ["560", "731", "79.3", "74.7", "50.0", "18.0", "46.6", "24/26", "60/64", "53/70", "12/78", "582", "545", "361", "371/755"]) {
    it(`"${n}" is not typed into web/src/ui`, () => expect(ui.includes(n)).toBe(false));
  }
});
