// Checks on the BUILT site (web/dist). Run `npm run build` first; `npm run verify` does build + test and sets
// REQUIRE_DIST=1 so a missing dist/ is a failure, not a skip.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CSP } from "../vite.config";

const DIST = join(__dirname, "..", "dist");
const has = existsSync(join(DIST, "index.html"));
if (process.env.REQUIRE_DIST && !has) throw new Error("web/dist missing: run npm run build");

function walk(d: string): string[] {
  return readdirSync(d).flatMap((n) => (statSync(join(d, n)).isDirectory() ? walk(join(d, n)) : [join(d, n)]));
}

const ALLOWED_LINK_HOSTS = new Set(["github.com"]);

describe.skipIf(!has)("built site", () => {
  const html = has ? readFileSync(join(DIST, "index.html"), "utf8") : "";
  const files = has ? walk(DIST) : [];
  const js = files.filter((f) => f.endsWith(".js")).map((f) => readFileSync(f, "utf8")).join("\n");
  const css = files.filter((f) => f.endsWith(".css")).map((f) => readFileSync(f, "utf8")).join("\n");

  it("ships only index.html plus hashed JS and CSS assets", () => {
    for (const f of files) expect(f.replace(DIST, "")).toMatch(/^\/(index\.html|assets\/index-[\w-]+\.(js|css))$/);
  });

  it("puts the exact CSP meta first in <head>, with connect-src 'none'", () => {
    const head = html.slice(html.indexOf("<head>") + 6).trimStart();
    const esc = CSP.replace(/'/g, "&#39;");
    expect(head.startsWith(`<meta http-equiv="Content-Security-Policy" content="${esc}">`)).toBe(true);
    expect(CSP).toContain("connect-src 'none'");
    expect(CSP).toContain("default-src 'self'");
  });

  it("has no inline script, inline handler or external resource in HTML/CSS", () => {
    for (const m of html.matchAll(/<script\b[^>]*>/g)) expect(m[0]).toMatch(/\ssrc="\/edf-privacy-audit\/assets\//);
    expect(html).not.toMatch(/<script\b[^>]*>[^<\s]/);
    expect(html).not.toMatch(/\son[a-z]+=/i);
    expect(html).not.toMatch(/(src|href)="https?:/);
    expect(css).not.toMatch(/@import|url\(\s*['"]?https?:/i);
  });

  it("contains no network API in the JavaScript bundle", () => {
    for (const api of ["fetch(", "new XMLHttpRequest", "new WebSocket", "new EventSource", ".sendBeacon(", "importScripts(", "new Worker(", "new SharedWorker(", "eval(", "new Function("]) {
      expect(js.includes(api), api).toBe(false);
    }
  });

  it("only links (never loads) external URLs, and only to allowed hosts", () => {
    const urls = [...js.matchAll(/https?:\/\/[^\s"'`)<>\\]+/g)].map((m) => m[0]);
    for (const u of urls) expect(ALLOWED_LINK_HOSTS.has(new URL(u).host), u).toBe(true);
  });
});
