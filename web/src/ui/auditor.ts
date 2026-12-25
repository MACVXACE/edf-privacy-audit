// Tab 1: live auditor and scrubber. Files are read with File.slice() inside this tab; nothing is uploaded
// (the built page's CSP sets connect-src 'none', so the browser itself refuses any network request).
import pkg from "../../package.json";
import fixtures from "../data/fixtures.json";
import { auditScansTsv, auditVmrk, generateDatabom, hashEdf, isSupported, RESIDUAL_UNVERIFIED_SURFACES } from "../engine/databom";
import { type Layout, LayoutError, recordOffset } from "../engine/layout";
import { RULESET } from "../engine/rules";
import { type ScanReport, scanSource, vocabSet } from "../engine/scan";
import { SCRUB_CAP_BYTES, type ScrubReport, scrubBytes } from "../engine/scrub";
import { type ByteSource, fromBlob, fromBytes } from "../engine/source";
import { bytesHuman, clear, download, h, pill } from "./dom";
import { hexView, type Region } from "./hexview";

type Kind = "edf" | "vmrk" | "scans" | "other";
interface Entry {
  id: number;
  relPath: string;
  size: number;
  kind: Kind;
  src: ByteSource;
  blob?: Blob;
  bytes?: Uint8Array;
  vocab: string[];
  demo: boolean;
  scan?: ScanReport & { layout: Layout };
  side?: { status: string; findings: string[] };
  error?: string;
  ms?: number;
  scrub?: { report: ScrubReport; out?: Uint8Array; webcrypto?: { inMatch: boolean; outMatch: boolean }; outName: string };
}

const entries: Entry[] = [];
let selected: Entry | null = null;
let nextId = 1;
let showSamples = false;
let region: Region | null = null;
const VERSION = pkg.version;

function kindOf(name: string): Kind {
  const low = name.toLowerCase();
  if (low.endsWith(".edf") || low.endsWith(".bdf")) return "edf";
  if (low.endsWith(".vmrk")) return "vmrk";
  if (low.endsWith("_scans.tsv")) return "scans";
  return "other";
}

function b64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

async function analyse(e: Entry): Promise<void> {
  const t0 = performance.now();
  try {
    if (e.kind === "edf") e.scan = await scanSource(e.src, e.relPath, vocabSet(e.vocab));
    else if (e.kind === "vmrk") e.side = await auditVmrk(e.src);
    else if (e.kind === "scans") e.side = await auditScansTsv(e.src);
    e.error = undefined;
  } catch (err) {
    e.scan = undefined;
    e.error = err instanceof LayoutError ? `Not a parseable EDF/BDF file: ${err.message}` : String(err);
  }
  e.ms = performance.now() - t0;
}

async function addFiles(list: { relPath: string; blob?: Blob; bytes?: Uint8Array; vocab?: string[]; demo?: boolean }[]) {
  const fresh: Entry[] = [];
  for (const f of list) {
    const kind = kindOf(f.relPath);
    if (!isSupported(f.relPath.split("/").pop()!) && kind === "other") continue;
    const src = f.bytes ? fromBytes(f.bytes) : fromBlob(f.blob!);
    const e: Entry = { id: nextId++, relPath: f.relPath, size: src.size, kind, src, blob: f.blob, bytes: f.bytes,
      vocab: f.vocab ?? [], demo: !!f.demo };
    entries.push(e);
    fresh.push(e);
  }
  render();
  // at most 4 files at a time
  let i = 0;
  await Promise.all(Array.from({ length: 4 }, async () => {
    while (i < fresh.length) {
      const e = fresh[i++];
      await analyse(e);
      render();
    }
  }));
  if (!selected && fresh.length) select(fresh[0]);
}

function select(e: Entry) {
  selected = e;
  region = null;
  if (e.scan) region = { start: 0, bytes: new Uint8Array(0), title: "Main header" };
  render();
  if (e.scan) void showRegion(e, 0, 256, "Main header, bytes 0-255");
}

async function showRegion(e: Entry, start: number, len: number, title: string) {
  const s = Math.max(0, start);
  const bytes = await e.src.read(s, Math.min(len, Math.max(0, e.size - s)));
  region = { start: s, bytes, title };
  render();
}

function statusPill(e: Entry): HTMLElement {
  if (e.error) return pill("UNPARSEABLE", "high");
  if (e.scan) {
    const st = e.scan.audit_status;
    return st === "clean" ? pill("CLEAN", "clean") : st === "incomplete" ? pill("INCOMPLETE", "incomplete")
      : pill(`${e.scan.findings.length} FINDING${e.scan.findings.length === 1 ? "" : "S"}`, "high");
  }
  if (e.side) return e.side.status === "pass" ? pill("PASS", "clean") : pill("FAIL", "high");
  if (e.kind === "other") return pill("HASH ONLY", "medium");
  return pill("…", "medium");
}

let root: HTMLElement;

export function mountAuditor(el: HTMLElement) {
  root = el;
  render();
}

function onDrop(ev: DragEvent) {
  ev.preventDefault();
  (ev.currentTarget as HTMLElement).classList.remove("over");
  const items = ev.dataTransfer?.items;
  const files: { relPath: string; blob: Blob }[] = [];
  const pending: Promise<void>[] = [];
  const walk = (entry: FileSystemEntry, prefix: string): Promise<void> =>
    new Promise((resolve) => {
      if (entry.isFile) {
        (entry as FileSystemFileEntry).file((f) => {
          files.push({ relPath: prefix + f.name, blob: f });
          resolve();
        }, () => resolve());
      } else if (entry.isDirectory) {
        const reader = (entry as FileSystemDirectoryEntry).createReader();
        const all: FileSystemEntry[] = [];
        const readBatch = () => reader.readEntries(async (batch) => {
          if (batch.length) {
            all.push(...batch);
            readBatch();
          } else {
            await Promise.all(all.map((c) => walk(c, prefix + entry.name + "/")));
            resolve();
          }
        }, () => resolve());
        readBatch();
      } else resolve();
    });
  if (items) {
    for (const it of Array.from(items)) {
      const en = it.webkitGetAsEntry?.();
      if (en) pending.push(walk(en, ""));
    }
  }
  void Promise.all(pending).then(() => addFiles(files));
}

function fileInput(dir: boolean): HTMLElement {
  const input = h("input", { type: "file", multiple: true, id: dir ? "dirpick" : "filepick" }) as HTMLInputElement;
  if (dir) input.setAttribute("webkitdirectory", "");
  input.addEventListener("change", () => {
    const fs = Array.from(input.files ?? []);
    void addFiles(fs.map((f) => ({ relPath: (f as File & { webkitRelativePath?: string }).webkitRelativePath || f.name, blob: f })));
    input.value = "";
  });
  return h("label", { class: "btn" }, dir ? "Choose folder" : "Choose files", input);
}

function leftColumn(): HTMLElement {
  const drop = h("div", {
    class: "drop",
    ondragover: (ev: DragEvent) => { ev.preventDefault(); (ev.currentTarget as HTMLElement).classList.add("over"); },
    ondragleave: (ev: DragEvent) => (ev.currentTarget as HTMLElement).classList.remove("over"),
    ondrop: onDrop,
  },
  h("div", {}, "Drop .edf, .bdf, .vmrk, *_scans.tsv files or a BIDS folder"),
  h("div", { class: "small" }, "Read locally with File.slice(); nothing leaves this tab."),
  h("div", {}, fileInput(false), fileInput(true)));

  const demo = h("div", {},
    ...fixtures.fixtures.map((f) => h("button", {
      class: "btn", title: `${f.name} · ${f.size} bytes · sha256 ${f.sha256.slice(0, 12)}…`,
      onclick: () => void addFiles([{ relPath: f.name, bytes: b64(f.b64), vocab: f.vocab, demo: true }]),
    }, f.label)));

  const rows = entries.map((e) => h("tr", { class: `click ${e === selected ? "sel" : ""}`, onclick: () => select(e) },
    h("td", { class: "mono small", title: e.relPath }, e.relPath.length > 38 ? "…" + e.relPath.slice(-37) : e.relPath),
    h("td", { class: "mono small" }, bytesHuman(e.size)),
    h("td", {}, statusPill(e))));

  return h("div", {},
    h("section", { class: "panel" }, h("h2", {}, "Load files"), drop),
    h("section", { class: "panel" }, h("h2", {}, "15-second demo: synthetic fixtures"), demo,
      h("p", { class: "small muted" }, "Built from testkit/gen_audit_cases.py. Every planted identifier is a synthetic ZQ… string.")),
    h("section", { class: "panel" }, h("h2", {}, `Files (${entries.length})`),
      entries.length ? h("table", {}, h("tbody", {}, rows)) : h("p", { class: "muted small" }, "No files loaded."),
      entries.length ? batchBom() : null));
}

function batchBom(): HTMLElement {
  const redact = h("input", { type: "checkbox", checked: true, id: "redact" }) as HTMLInputElement;
  return h("div", { class: "small" },
    h("label", {}, redact, " redact file paths (SHA-256 prefix)"),
    h("div", {}, h("button", {
      class: "btn", onclick: async () => {
        const bom = await generateDatabom(entries.map((e) => ({ relPath: e.relPath, src: e.src })),
          { toolVersion: VERSION, redactPaths: redact.checked, rootName: "dataset" });
        download("databom.cdx.json", JSON.stringify(bom, null, 2) + "\n", "application/json");
      },
    }, "Download DataBOM (all files)")));
}

function findingsTable(e: Entry): HTMLElement {
  const s = e.scan!;
  if (!s.findings.length) {
    return h("p", {}, pill("CLEAN", "clean"), " No finding in the headers, the geometry or ",
      `${s.coverage.annotation_bytes_scanned} annotation bytes across ${s.coverage.records_scanned} records`,
      s.allowlisted ? ` (${s.allowlisted} allowlisted descriptions not counted).` : ".");
  }
  return h("table", {},
    h("thead", {}, h("tr", {}, ...["Sev", "Code", "Location", "Bytes", showSamples ? "Sample (local only)" : "Sample"].map((t) => h("th", {}, t)))),
    h("tbody", {}, ...s.findings.map((f) => h("tr", {},
      h("td", {}, pill(f.severity.toUpperCase(), f.severity)),
      h("td", { class: "mono small" }, f.code),
      h("td", { class: "mono small" }, f.location),
      h("td", { class: "mono small" }, ...f.spans.slice(0, 4).map(([o, l]) => h("button", {
        class: "btn", title: "show in hex inspector",
        onclick: () => void showRegion(e, Math.floor(o / 16) * 16 - 32, Math.max(256, Math.ceil((l + 64) / 16) * 16), `${f.code} at byte ${o}`),
      }, `${o}+${l}`)), f.span_count > 4 ? ` +${f.span_count - 4}` : ""),
      h("td", { class: "mono small" }, f.sample ? (showSamples ? f.sample : "<hidden>") : "")))));
}

function regionButtons(e: Entry): HTMLElement {
  const L = e.scan!.layout;
  const rec = h("input", { type: "number", min: 0, max: Math.max(0, L.nrecComplete - 1), value: 0, style: "width:6em" }) as HTMLInputElement;
  const btns: HTMLElement[] = [
    h("button", { class: "btn", onclick: () => void showRegion(e, 0, 256, "Main header, bytes 0-255") }, "Main header 0-255"),
    h("button", { class: "btn", onclick: () => void showRegion(e, 256, Math.min(256 * L.ns, 4096), `Signal headers, bytes 256-${256 * (L.ns + 1) - 1}`) }, "Signal headers"),
  ];
  if (L.scannable && L.annSignals.length && L.nrecComplete) {
    btns.push(h("span", { class: "small mono" }, " record ", rec,
      h("button", { class: "btn", onclick: () => {
        const r = Math.min(Math.max(0, Number(rec.value) || 0), L.nrecComplete - 1);
        const sp = L.spans[L.annSignals[0]];
        void showRegion(e, recordOffset(L, r) + sp.offset, Math.min(sp.length, 4096), `Record ${r}, first annotation signal`);
      } }, "Annotation span")));
  }
  return h("div", {}, ...btns);
}

function cliCommand(e: Entry): string {
  const q = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
  const name = e.relPath.split("/").pop()!;
  const out = name.replace(/(\.[^.]+)$/, "_scrubbed$1");
  return `edf-privacy-audit scrub ${q(name)} -o ${q(out)}` + (e.vocab.length ? " --keep-vocab keep_vocab.txt" : "") +
    " --databom databom.cdx.json";
}

async function concatSignals(bytes: Uint8Array, L: Layout): Promise<Uint8Array> {
  const keep = L.spans.filter((sp) => !L.annSignals.includes(sp.signal));
  const per = keep.reduce((a, s) => a + s.length, 0);
  const out = new Uint8Array(per * L.nrecComplete);
  let o = 0;
  for (let r = 0; r < L.nrecComplete; r++) {
    const base = recordOffset(L, r);
    for (const sp of keep) {
      out.set(bytes.subarray(base + sp.offset, base + sp.offset + sp.length), o);
      o += sp.length;
    }
  }
  return out;
}

async function webcryptoHex(b: Uint8Array): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", b as BufferSource));
  return Array.from(d, (x) => x.toString(16).padStart(2, "0")).join("");
}

async function runScrub(e: Entry, keepTime: boolean) {
  const bytes = e.bytes ?? new Uint8Array(await e.blob!.arrayBuffer());
  const vocab = vocabSet(e.vocab);
  const name = e.relPath.split("/").pop()!;
  const outName = name.replace(/(\.[^.]+)$/, "_scrubbed$1");
  try {
    const res = await scrubBytes(bytes, vocab, keepTime);
    let webcrypto: { inMatch: boolean; outMatch: boolean } | undefined;
    if (res.out && res.report.signal_sha256_in) {
      const L = e.scan!.layout;
      webcrypto = {
        inMatch: (await webcryptoHex(await concatSignals(bytes, L))) === res.report.signal_sha256_in,
        outMatch: (await webcryptoHex(await concatSignals(res.out, L))) === res.report.signal_sha256_out,
      };
    }
    e.scrub = { ...res, webcrypto, outName };
  } catch (err) {
    e.scrub = { report: { status: "refused", reason: String(err) } as ScrubReport, outName };
  }
  render();
}

function markdownReport(e: Entry): string {
  const r = e.scrub!.report;
  const lines = [
    `# edf-privacy-audit ${VERSION} scrub report`, "",
    `- Ruleset: ${r.ruleset}`, `- Status: **${r.status}**`, `- Output file: \`${e.scrub!.outName}\``,
    `- Output SHA-256: \`${r.output_sha256}\``,
    `- signal_sha256 in: \`${r.signal_sha256_in}\``, `- signal_sha256 out: \`${r.signal_sha256_out}\``,
    e.scrub!.webcrypto ? `- WebCrypto cross-check of signal_sha256: in ${e.scrub!.webcrypto.inMatch ? "match" : "MISMATCH"}, out ${e.scrub!.webcrypto.outMatch ? "match" : "MISMATCH"}` : "",
    `- Timekeeping onsets preserved: ${r.timekeeping_onsets}`,
    `- Descriptions removed: ${r.removed_descriptions}`,
    `- Allowlisted descriptions kept: ${Object.entries(r.kept).map(([k, v]) => `${k} x${v}`).join(", ") || "none"}`,
    `- Header fields rewritten: ${r.header_fields_rewritten.join(", ") || "none"}`,
    `- Signal-header fields blanked: ${r.signal_fields_blanked.length}`,
    `- starttime: ${r.keep_time ? "kept (--keep-time)" : "set to 00.00.00"}`, "",
    "## Verifier (all six must pass before any output is written)", "",
    ...Object.entries(r.checks).map(([k, v]) => `- ${v ? "PASS" : "FAIL"} ${k}`), "",
    "## Not inspected (residual surfaces)", "", ...RESIDUAL_UNVERIFIED_SURFACES.map((s) => `- ${s}`), "",
    "This is a binary-layer metadata and annotation scrub. It is not a certification of de-identification.",
  ];
  return lines.filter((l) => l !== "").join("\n").replace(/\n## /g, "\n\n## ") + "\n";
}

function scrubPanel(e: Entry): HTMLElement {
  const s = e.scan!;
  const panel = h("section", { class: "panel" }, h("h2", {}, "Scrub locally (spec-preserving, self-verifying)"));
  if (e.size > SCRUB_CAP_BYTES) {
    panel.append(h("p", {}, `This file is ${bytesHuman(e.size)}. In-browser scrubbing is limited to ${bytesHuman(SCRUB_CAP_BYTES)}; `,
      "run the same engine locally instead:"), h("pre", { class: "snip" }, cliCommand(e)));
    return panel;
  }
  const vocabBox = h("textarea", { "aria-label": "keep vocabulary" }) as HTMLTextAreaElement;
  vocabBox.value = e.vocab.join("\n");
  const keepTime = h("input", { type: "checkbox" }) as HTMLInputElement;
  panel.append(
    h("label", { class: "small" }, `Keep vocabulary: exact annotation descriptions to keep, one per line (empty = remove all annotation text)`,
      e.demo && e.vocab.length ? h("span", { class: "muted" }, " · pre-filled with the demo vocabulary") : ""),
    vocabBox,
    h("label", { class: "small" }, keepTime, " keep starttime (default: set to 00.00.00)"),
    h("div", {},
      h("button", { class: "btn", onclick: async () => { e.vocab = vocabBox.value.split("\n").map((x) => x.replace(/\r$/, "")).filter(Boolean); e.scrub = undefined; await analyse(e); render(); } }, "Re-scan with vocabulary"),
      h("button", { class: "btn primary", disabled: s.audit_status === "incomplete", onclick: () => { e.vocab = vocabBox.value.split("\n").map((x) => x.replace(/\r$/, "")).filter(Boolean); void runScrub(e, keepTime.checked); } }, "Scrub")),
    s.audit_status === "incomplete" ? h("p", { class: "small" }, "Scrub is disabled: an integrity finding means the file's layout cannot be trusted.") : "");
  const sc = e.scrub;
  if (sc) {
    const r = sc.report;
    panel.append(h("div", { class: "warn" }, r.status === "scrubbed"
      ? `Scrubbed and verified 6/6. Re-audit: 0 findings outside the allowlist; ${Object.values(r.kept).reduce((a, b) => a + b, 0)} allowlisted description(s) kept.`
      : `Refused, nothing written. ${r.reason}`));
    if (r.checks && Object.keys(r.checks).length) {
      panel.append(h("ul", { class: "checks" }, ...Object.entries(r.checks).map(([k, v]) => h("li", { class: v ? "ok" : "bad" }, k))));
    }
    if (r.signal_sha256_in) {
      panel.append(h("div", { class: "kv" },
        h("div", {}, "signal_sha256 in"), h("div", {}, r.signal_sha256_in),
        h("div", {}, "signal_sha256 out"), h("div", {}, r.signal_sha256_out ?? "—"),
        h("div", {}, "WebCrypto check"), h("div", {}, sc.webcrypto ? `in ${sc.webcrypto.inMatch ? "match" : "MISMATCH"} · out ${sc.webcrypto.outMatch ? "match" : "MISMATCH"}` : "—"),
        h("div", {}, "timekeeping onsets"), h("div", {}, String(r.timekeeping_onsets)),
        h("div", {}, "removed / kept"), h("div", {}, `${r.removed_descriptions} removed · ${Object.entries(r.kept).map(([k, v]) => `${k} ×${v}`).join(", ") || "none kept"}`),
        h("div", {}, "header rewritten"), h("div", {}, r.header_fields_rewritten.join(", ") || "none"),
        h("div", {}, "signal fields blanked"), h("div", {}, String(r.signal_fields_blanked.length)),
        h("div", {}, "output sha256"), h("div", {}, r.output_sha256 ?? "—")));
    }
    if (sc.out) {
      const out = sc.out;
      panel.append(h("div", {},
        h("button", { class: "btn primary", onclick: () => download(sc.outName, out, "application/octet-stream") }, "Download scrubbed file"),
        h("button", { class: "btn", onclick: async () => {
          const bom = await generateDatabom([{ relPath: sc.outName, src: fromBytes(out) }], { toolVersion: VERSION, redactPaths: true, keepVocab: vocabSet(e.vocab) });
          download(sc.outName + ".cdx.json", JSON.stringify(bom, null, 2) + "\n", "application/json");
        } }, "Download DataBOM (CycloneDX 1.7)"),
        h("button", { class: "btn", onclick: () => download(sc.outName + ".report.md", markdownReport(e), "text/markdown") }, "Download report (Markdown)"),
        h("button", { class: "btn", onclick: () => void addFiles([{ relPath: sc.outName, bytes: out, vocab: e.vocab }]) }, "Re-audit output")));
    }
  }
  return panel;
}

function detail(): HTMLElement {
  const e = selected;
  if (!e) {
    return h("section", { class: "panel" }, h("h2", {}, "Inspector"),
      h("p", {}, "Load a file or click a demo fixture. The header is parsed in milliseconds; annotation spans are read record by record."),
      h("p", { class: "small muted" }, `Ruleset ${RULESET}. Scrubbing runs in this tab for files up to ${bytesHuman(SCRUB_CAP_BYTES)}.`));
  }
  const out = h("div", {});
  const head = h("section", { class: "panel" }, h("h2", {}, e.relPath), statusPill(e), " ",
    h("span", { class: "small muted" }, `${bytesHuman(e.size)} · analysed in ${e.ms !== undefined ? e.ms.toFixed(1) : "…"} ms (measured now, in this browser)`));
  out.append(head);
  if (e.error) {
    head.append(h("p", {}, e.error), h("p", { class: "small" }, "The CLI exits with code 2 for this file. It is reported as incomplete in a DataBOM."));
    return out;
  }
  if (e.side) {
    head.append(h("p", { class: "mono small" }, e.side.findings.length ? e.side.findings.join(", ") : "no finding"),
      h("p", { class: "small muted" }, "Whole file read line by line."));
    return out;
  }
  if (e.kind === "other") {
    head.append(h("p", { class: "small" }, "Hashed only in the DataBOM; this file type is not inspected."));
    return out;
  }
  const s = e.scan;
  if (!s) return out;
  const L = s.layout;
  const c = s.coverage;
  head.append(h("div", { class: "kv" },
    h("div", {}, "format"), h("div", {}, `${s.format}${s.is_plus ? "+" + L.plusKind : ""} · ${L.bps ? L.bps * 8 : "?"}-bit samples`),
    h("div", {}, "signals / annotation signals"), h("div", {}, `${s.n_signals} / ${c.annotation_signals}`),
    h("div", {}, "records declared / scanned"), h("div", {}, `${c.records_declared} / ${c.records_scanned}${c.partial_record_scanned ? " + partial" : ""}`),
    h("div", {}, "annotation bytes scanned"), h("div", {}, String(c.annotation_bytes_scanned)),
    h("div", {}, "trailing bytes"), h("div", {}, String(c.trailing_bytes)),
    h("div", {}, "allowlisted descriptions"), h("div", {}, String(s.allowlisted))));
  const tog = h("input", { type: "checkbox", checked: showSamples }) as HTMLInputElement;
  tog.addEventListener("change", () => { showSamples = tog.checked; render(); });
  out.append(h("section", { class: "panel" }, h("h2", {}, "Findings"),
    h("label", { class: "small" }, tog, " show raw samples (they may be PHI; shown only in this tab)"), findingsTable(e)));
  const hl = s.findings.flatMap((f) => f.spans);
  out.append(h("section", { class: "panel" }, h("h2", {}, "Byte inspector"), regionButtons(e),
    region && region.bytes.length ? h("div", {}, h("p", { class: "small mono" }, region.title), hexView(region, hl)) : h("p", { class: "muted small" }, "…"),
    h("p", { class: "small muted" }, "Raw bytes, shown only in this tab. Highlighted bytes are finding spans. ¶ = 0x14 (TAL separator), · = 0x15 (duration).")));
  if (e.kind === "edf") out.append(scrubPanel(e));
  return out;
}

function render() {
  if (!root) return;
  clear(root);
  root.append(h("div", { class: "grid" }, leftColumn(), detail()));
}

export { hashEdf };
