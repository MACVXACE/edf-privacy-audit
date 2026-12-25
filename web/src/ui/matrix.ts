// Tab 2: 7-tool / 8-config x 6-case leak matrix, read from the bundled export of results/audit_results.json.
// Every number below is computed here from that file; none is typed in.
import data from "../data/auditMatrix.json";
import upstream from "../data/upstream.json";
import { clear, h, pill } from "./dom";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Row = Record<string, any>;
const CONTROL = "INPUT_CONTROL (no anonymizer)";
const rows = data.rows as unknown as Row[];
const tools = [...new Set(rows.map((r) => r.tool))];
const cases = data.cases;
let sel: Row | null = null;

export function headline() {
  const ex = rows.filter((r) => r.status === "RAN" && r.tool !== CONTROL);
  const grp = (g: string) => {
    const runs = ex.filter((r) => r.groups && r.groups[g]);
    return {
      runs: runs.length,
      leakedRuns: runs.filter((r) => r.groups[g].leaked > 0).length,
      canaries: runs.reduce((a, r) => a + r.groups[g].total, 0),
      leaked: runs.reduce((a, r) => a + r.groups[g].leaked, 0),
    };
  };
  const cd = ex.filter((r) => r.groups && (r.groups.c || r.groups.d));
  const cdLeakedRuns = cd.filter((r) => (r.groups.c?.leaked ?? 0) + (r.groups.d?.leaked ?? 0) > 0).length;
  const cdTotal = cd.reduce((a, r) => a + (r.groups.c?.total ?? 0) + (r.groups.d?.total ?? 0), 0);
  const cdLeaked = cd.reduce((a, r) => a + (r.groups.c?.leaked ?? 0) + (r.groups.d?.leaked ?? 0), 0);
  const bids = ex.filter((r) => r.tool.startsWith("mne-bids") && (r.groups?.c || r.groups?.d));
  const tsvRuns = bids.filter((r) => r.events_tsv_canaries > 0);
  return {
    executed: ex.length, a: grp("a"), b: grp("b"),
    cd: { runs: cd.length, leakedRuns: cdLeakedRuns, canaries: cdTotal, leaked: cdLeaked },
    eventsTsv: { runs: bids.length, leakedRuns: tsvRuns.length, canaries: tsvRuns.reduce((a, r) => a + r.events_tsv_canaries, 0) },
  };
}

function cell(r: Row | undefined): HTMLElement {
  if (!r) return h("td", {}, "");
  const ran = r.status === "RAN";
  const cls = !ran ? "" : r.n_leaked === r.n_canaries ? "leak" : r.n_leaked > 0 ? "part" : "";
  return h("td", {
    class: `cell ${cls} ${sel === r ? "sel" : ""}`, tabindex: 0, role: "button",
    "aria-label": `${r.tool} on ${r.case}`,
    onclick: () => { sel = r; render(); },
    onkeydown: (ev: KeyboardEvent) => { if (ev.key === "Enter") { sel = r; render(); } },
  }, ran ? `${r.n_leaked}/${r.n_canaries}` : r.status === "NOT_EXECUTED_LOCALLY" ? "n/e" : r.status);
}

function detail(): HTMLElement {
  if (!sel) return h("p", { class: "muted" }, "Click a cell to see where the planted strings survived.");
  const r = sel;
  const kv = h("div", { class: "kv" },
    h("div", {}, "tool"), h("div", {}, r.tool), h("div", {}, "case"), h("div", {}, `${r.case} · ${r.file} · ${r.format}`),
    h("div", {}, "status"), h("div", {}, r.status));
  if (r.status === "RAN") {
    const g = r.groups as Record<string, { leaked: number; total: number }>;
    const names: Record<string, string> = { a: "main header", b: "signal headers", c: "TAL free text", d: "Record-0 timekeeping TAL" };
    kv.append(
      h("div", {}, "canaries leaked"), h("div", {}, `${r.n_leaked}/${r.n_canaries}`),
      ...Object.entries(g).flatMap(([k, v]) => [h("div", {}, `  (${k}) ${names[k]}`), h("div", {}, `${v.leaked}/${v.total}`)]),
      h("div", {}, "leak locations"), h("div", {}, r.leak_regions.join("; ") || "none"),
      h("div", {}, "in *_events.tsv"), h("div", {}, String(r.events_tsv_canaries)),
      h("div", {}, "clinical tags kept"), h("div", {}, Object.entries(r.tags).map(([t, v]) => `${t}: ${v}`).join(" · ")),
      h("div", {}, "signal_sha256 pre = post"), h("div", {}, r.signal_sha256_match ? "yes" : "no"),
      h("div", {}, "output layout consistent"), h("div", {}, r.output_layout_consistent ? "yes" : "no"),
      h("div", {}, "version field after"), h("div", {}, JSON.stringify(r.header_after_version)),
      h("div", {}, "reserved field after"), h("div", {}, JSON.stringify(r.header_after_reserved)),
      h("div", {}, "loads (mne / edfio)"), h("div", {}, `${r.loads.mne} / ${r.loads.edfio}`),
      h("div", {}, "output files"), h("div", {}, r.output_files.join(", ")));
  } else {
    kv.append(h("div", {}, "reason"), h("div", {}, r.reason || "—"));
  }
  return kv;
}

let root: HTMLElement;
export function mountMatrix(el: HTMLElement) {
  root = el;
  render();
}

function render() {
  clear(root);
  const hd = headline();
  const byKey = new Map(rows.map((r) => [`${r.tool}|${r.case}`, r]));
  root.append(
    h("section", { class: "panel" }, h("h2", {}, "Synthetic leak audit: what default anonymizers leave behind"),
      h("div", { class: "cards" },
        h("div", { class: "card" }, h("div", { class: "big" }, `${hd.cd.leakedRuns}/${hd.cd.runs}`),
          h("div", {}, "executed runs leaked TAL / Record-0 annotation canaries"), h("div", { class: "small muted" }, `${hd.cd.leaked}/${hd.cd.canaries} canaries`)),
        h("div", { class: "card" }, h("div", { class: "big" }, `${hd.b.leakedRuns}/${hd.b.runs}`),
          h("div", {}, "runs leaked signal-header canaries"), h("div", { class: "small muted" }, `${hd.b.leaked}/${hd.b.canaries} canaries`)),
        h("div", { class: "card" }, h("div", { class: "big" }, `${hd.a.leakedRuns}/${hd.a.runs}`),
          h("div", {}, "runs leaked main-header canaries"), h("div", { class: "small muted" }, `${hd.a.leaked}/${hd.a.canaries} canaries`)),
        h("div", { class: "card" }, h("div", { class: "big" }, `${hd.eventsTsv.leakedRuns}/${hd.eventsTsv.runs}`),
          h("div", {}, "mne-bids runs copied annotation canaries into *_events.tsv"), h("div", { class: "small muted" }, `${hd.eventsTsv.canaries} canaries`))),
      h("p", { class: "small muted" }, `Source: ${data.source}, generated ${data.generated_utc}; ${hd.executed} executed anonymizer runs on 6 synthetic files. Default settings; packages ${Object.entries(data.packages ?? {}).map(([k, v]) => `${k} ${v}`).join(", ")}.`)),
    h("section", { class: "panel" }, h("h2", {}, "Tool × case (canaries leaked / planted)"),
      h("div", { style: "overflow-x:auto" }, h("table", { class: "matrix" },
        h("thead", {}, h("tr", {}, h("th", {}, "Tool"), ...cases.map((c) => h("th", { title: c.file }, `${c.case} ${c.format}`)))),
        h("tbody", {}, ...tools.map((t) => h("tr", {}, h("td", { class: "mono small" }, t), ...cases.map((c) => cell(byKey.get(`${t}|${c.case}`)))))))),
      h("p", { class: "small muted" }, "Dark = every planted string survived; shaded = some survived; n/e = not executed locally. Click a cell."),
      detail()),
    h("section", { class: "panel" }, h("h2", {}, `Reported upstream (as of ${upstream.as_of}, from README)`),
      h("table", {}, h("thead", {}, h("tr", {}, ...["Repository", "Item", "Type", "Status"].map((x) => h("th", {}, x)))),
        h("tbody", {}, ...upstream.rows.map((u) => h("tr", {},
          h("td", { class: "mono small" }, u.repository),
          h("td", {}, ...u.links.slice(0, 1).map((l) => h("a", { href: l.url, rel: "noopener noreferrer", target: "_blank" }, `${u.repository.split("/")[1]}${l.text}`))),
          h("td", { class: "small" }, u.type),
          h("td", { class: "small" }, u.status.replace(/\[([^\]]+)\]\([^)]+\)/g, "$1")))))),
      h("p", { class: "small muted" }, "Static table: this page makes no network requests, so statuses are not refreshed live. Links open github.com in a new tab.")),
  );
  void pill;
}
