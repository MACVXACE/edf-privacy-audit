// About: what is and is not inspected, the privacy boundary of this page, and measured benchmarks
// (bundled from results/benchmarks.json; nothing here is typed in by hand).
import bench from "../data/benchmarks.json";
import prov from "../data/provenance.json";
import { RESIDUAL_UNVERIFIED_SURFACES } from "../engine/databom";
import { SCRUB_CAP_BYTES } from "../engine/scrub";
import { bytesHuman, clear, h } from "./dom";

export function mountAbout(root: HTMLElement) {
  clear(root);
  const b = bench as Record<string, any>;
  root.append(
    h("section", { class: "panel" }, h("h2", {}, "What this page does"),
      h("ul", {},
        h("li", {}, "Parses EDF, EDF+, BDF and BDF+ headers, signal headers and every annotation (TAL) span of every data record, plus BrainVision .vmrk markers and BIDS *_scans.tsv, with the same ruleset (epa-2.1) as the Python CLI. A parity test suite checks both engines give identical results on 52 hand-specified checks and 200 fuzzed files."),
        h("li", {}, `Scrubs a file in this tab (up to ${bytesHuman(SCRUB_CAP_BYTES)}): patient, recording, startdate, starttime, reserved, signal transducer / prefiltering / reserved, and every annotation description not in your keep list. Signal samples, header geometry, the BDF 0xFF BIOSEMI marker and EDF+D record onsets are never changed; six checks must pass before a download is offered.`),
        h("li", {}, "Emits a CycloneDX 1.7 DataBOM with SHA-256 hashes, per-file findings and coverage, and declared residual surfaces."))),
    h("section", { class: "panel" }, h("h2", {}, "Privacy boundary"),
      h("p", {}, "This is a static page. The deployed HTML carries Content-Security-Policy connect-src 'none', so the browser blocks fetch, XHR, WebSocket and beacon requests from this page. Files are read with File.slice() and stay in this tab. There are no analytics, fonts or third-party scripts. You can confirm it in DevTools > Network: after the page loads, dropping or scrubbing a file adds no request."),
      h("p", { class: "small muted" }, "Links to GitHub or PyPI are ordinary links; they only load when you click them.")),
    h("section", { class: "panel" }, h("h2", {}, "Not inspected"),
      h("ul", { class: "mono small" }, ...RESIDUAL_UNVERIFIED_SURFACES.map((s) => h("li", {}, s))),
      h("p", {}, "A clean result is a binary-layer metadata and annotation check. It is not a de-identification certificate and not a statement of compliance with any law or regulation.")),
    h("section", { class: "panel" }, h("h2", {}, "Benchmarks (measured)"),
      b.measured === false
        ? h("p", { class: "muted" }, "Not measured yet.")
        : h("div", {},
          h("p", { class: "small muted" }, `Measured ${b.measured_utc} on ${b.machine?.platform ?? "?"}, ${b.machine?.cpu ?? ""}; Python ${b.machine?.python ?? "?"}, Node ${b.machine?.node ?? "?"}.`),
          h("table", {}, h("thead", {}, h("tr", {}, ...["Run", "File", "Wall time", "Peak RSS", "Notes"].map((x) => h("th", {}, x)))),
            h("tbody", {}, ...(b.runs as any[]).map((r) => h("tr", {}, h("td", { class: "mono small" }, r.name), h("td", { class: "small" }, r.file),
              h("td", { class: "mono" }, `${r.wall_s.toFixed(3)} s`), h("td", { class: "mono" }, r.peak_rss_mib != null ? `${r.peak_rss_mib.toFixed(1)} MiB` : "—"),
              h("td", { class: "small" }, r.note ?? ""))))))),
    h("section", { class: "panel" }, h("h2", {}, "Build provenance"),
      h("div", { class: "kv" }, ...Object.entries(prov.sources).flatMap(([k, v]) => [h("div", {}, k), h("div", {}, String(v))]))),
  );
}
