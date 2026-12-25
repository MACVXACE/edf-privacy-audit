// @vitest-environment jsdom
// Smoke test of the real UI code in a DOM: load the leaky demo fixture, check the findings render, scrub it with
// the demo vocabulary, and check the six checks, the WebCrypto cross-check and the re-audit all report success.
import { beforeAll, describe, expect, it } from "vitest";

async function until(pred: () => boolean, ms = 10000) {
  const t0 = Date.now();
  while (!pred()) {
    if (Date.now() - t0 > ms) throw new Error("timeout");
    await new Promise((r) => setTimeout(r, 20));
  }
}

describe("workbench UI", () => {
  beforeAll(async () => {
    document.body.innerHTML = '<div id="app"></div>';
    await import("../src/main");
  });

  it("renders four tabs and the census/matrix numbers from bundled data", () => {
    const tabs = [...document.querySelectorAll("nav.tabs button")].map((b) => b.textContent);
    expect(tabs).toHaveLength(4);
    const text = document.body.textContent ?? "";
    expect(text).toContain("24/26");
    expect(text).toContain("119/150 (79.3%)");
    expect(text).toContain("Not a measurement.");
  });

  it("audits and scrubs the leaky demo fixture end to end", async () => {
    const btn = [...document.querySelectorAll("button")].find((b) => b.textContent?.startsWith("Leaky hospital"))!;
    btn.click();
    await until(() => (document.body.textContent ?? "").includes("PATIENT_ID_NOT_SCRUBBED"));
    const text = document.body.textContent ?? "";
    for (const code of ["RECORDING_ID_NOT_SCRUBBED", "REAL_STARTDATE", "NONSTANDARD_SIGNAL_RESERVED", "NON_EMPTY_TAL_ANNOTATIONS"]) {
      expect(text).toContain(code);
    }
    // finding samples stay hidden until the user opts in (the hex view shows raw bytes by design)
    const sampleCells = [...document.querySelectorAll("tbody tr td:last-child")].map((td) => td.textContent);
    expect(sampleCells.filter((t) => t?.includes("ZQ"))).toEqual([]);
    expect(sampleCells.filter((t) => t === "<hidden>").length).toBeGreaterThanOrEqual(5);
    const scrub = [...document.querySelectorAll("button")].find((b) => b.textContent === "Scrub")!;
    scrub.click();
    await until(() => (document.body.textContent ?? "").includes("Scrubbed and verified 6/6"));
    const after = document.body.textContent ?? "";
    expect(document.querySelectorAll(".checks li.ok")).toHaveLength(6);
    expect(after).toContain("in match · out match");
    expect(after).toContain("0 findings outside the allowlist; 3 allowlisted description(s) kept");
    const reaudit = [...document.querySelectorAll("button")].find((b) => b.textContent === "Re-audit output")!;
    reaudit.click();
    await until(() => [...document.querySelectorAll("td")].some((td) => td.textContent?.includes("_scrubbed")));
    const row = [...document.querySelectorAll("tr")].find((tr) => tr.textContent?.includes("_scrubbed"))!;
    await until(() => row.isConnected === false || (document.body.textContent ?? "").includes("_scrubbed"));
    await until(() => [...document.querySelectorAll("tr")].some((tr) => tr.textContent?.includes("_scrubbed") && tr.textContent?.includes("CLEAN")));
  });
});
