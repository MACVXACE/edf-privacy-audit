// Tab 3: OpenNeuro census, aggregate only, read from the bundled copy of results/openneuro_census_summary.json.
import d from "../data/censusSummary.json";
import { clear, h, pct } from "./dom";

function bar(n: number, of: number): HTMLElement {
  return h("div", { class: "bar", "aria-hidden": "true" }, h("span", { style: `width:${of ? (100 * n) / of : 0}%` }));
}

export function mountCensus(root: HTMLElement) {
  clear(root);
  const e = d.edf_bdf_binary_headers;
  const ds = e.dataset_level_at_least_one_file;
  const fl = e.file_level;
  const nonPhPatient = fl.patient_bytes_8_87.edfplus_birthdate_present + fl.patient_bytes_8_87.non_placeholder_patient_string;
  const nonPhRec = fl.recording_bytes_88_167.edfplus_recording_startdate_present + fl.recording_bytes_88_167.non_placeholder_provenance;
  const v = d.brainvision_vmrk;
  const s = d.bids_scans_tsv as Record<string, number>;
  const sTotal = Object.values(s).reduce((a, b) => a + b, 0);
  const rowsDef: [string, string, number, number, number, number][] = [
    ["Plausible unmasked startdate", "bytes 168-175", ds.plausible_unmasked_date, e.datasets_with_edf_bdf, fl.startdate_bytes_168_175.plausible_unmasked_date, e.files_scanned],
    ["Non-placeholder recording field", "bytes 88-167", ds.non_placeholder_recording, e.datasets_with_edf_bdf, nonPhRec, e.files_scanned],
    ["Non-placeholder patient field", "bytes 8-87", ds.non_placeholder_patient, e.datasets_with_edf_bdf, nonPhPatient, e.files_scanned],
    ["EDF+ DD-MMM-YYYY birthdate pattern", "bytes 8-87", ds.edfplus_birthdate_present, e.datasets_with_edf_bdf, fl.patient_bytes_8_87.edfplus_birthdate_present, e.files_scanned],
    ["BrainVision .vmrk 14-digit timestamp", ".vmrk first 8 KiB", v.datasets_with_embedded_timestamp, v.datasets_with_brainvision, v.files_with_embedded_timestamp, v.vmrk_files_scanned],
  ];
  root.append(
    h("section", { class: "panel" }, h("h2", {}, "OpenNeuro binary-layer census (aggregate, zero-retention)"),
      h("div", { class: "cards" },
        h("div", { class: "card" }, h("div", { class: "big" }, String(d.datasets.unique_total)), h("div", {}, "EEG/iEEG datasets listed"),
          h("div", { class: "small muted" }, `eeg ${d.datasets.by_modality.eeg} · ieeg ${d.datasets.by_modality.ieeg} (a dataset can list both)`)),
        h("div", { class: "card" }, h("div", { class: "big" }, String(e.datasets_with_edf_bdf)), h("div", {}, "with EDF/BDF"),
          h("div", { class: "small muted" }, `${e.files_scanned} headers read, ${e.fetch_errors} fetch errors`)),
        h("div", { class: "card" }, h("div", { class: "big" }, String(v.datasets_with_brainvision)), h("div", {}, "with BrainVision"),
          h("div", { class: "small muted" }, `${v.vmrk_files_scanned} .vmrk files read`))),
      h("table", {}, h("thead", {}, h("tr", {}, ...["Pattern", "Bytes", "Datasets", "", "Files (sample)"].map((x) => h("th", {}, x)))),
        h("tbody", {}, ...rowsDef.map(([name, bytes, dn, dd, fn, fd]) => h("tr", {},
          h("td", {}, name), h("td", { class: "mono small" }, bytes),
          h("td", { class: "mono" }, `${dn}/${dd} (${pct(dn, dd)})`), h("td", { style: "width:120px" }, bar(dn, dd)),
          h("td", { class: "mono" }, `${fn}/${fd} (${pct(fn, fd)})`))))),
      h("p", { class: "small muted" }, `Census run ${d.census_timestamp_utc}. At most ${d.parameters.files_per_dataset} files per format per dataset were read, so file-level percentages describe that sample, not every file on OpenNeuro. Classified with ruleset census-v1 (the v2.0 DataBOM rules). Patterns measure unmasked-looking values, not confirmed PHI: BIDS allows shifted or synthetic dates.`)),
    h("section", { class: "panel" }, h("h2", {}, "BIDS *_scans.tsv acq_time"),
      h("div", { class: "warn" }, h("strong", {}, "Not a measurement. "),
        "The census-v1 check wraps its date pattern in \\b word boundaries, so it can never match the BIDS acq_time form 2024-03-15T09:30:00 ('T' is a word character). The has-ISO count below is therefore not evidence that acq_time values were masked. Found 2026-12-25 by the v2.1 parity spec; fixed in ruleset epa-2.1; the published census is unchanged."),
      h("table", {}, h("tbody", {}, ...Object.entries(s).map(([k, n]) => h("tr", {}, h("td", { class: "mono small" }, k), h("td", { class: "mono" }, `${n}/${sTotal}`))),
        h("tr", {}, h("td", { class: "mono small" }, "has_iso_acq_time (census-v1)"), h("td", { class: "mono" }, `${s.has_iso_acq_time ?? 0}/${sTotal}`))))),
    h("section", { class: "panel" }, h("h2", {}, "Method and responsible disclosure"),
      h("ul", { class: "small" },
        h("li", {}, "HTTP Range reads only: the first 256 bytes of EDF/BDF files and the first 8 KiB of .vmrk and *_scans.tsv files."),
        h("li", {}, "Classification in memory; only aggregate counts were written. No dataset IDs, file names or header text are published, here or in the repository."),
        h("li", {}, "The aggregate findings were sent privately to the OpenNeuro Helpdesk on 2026-12-15 (Ticket #13183)."))),
    h("section", { class: "panel" }, h("h2", {}, "Run the same checks on your data"),
      h("pre", { class: "snip" }, "pip install edf-privacy-audit\nedf-privacy-audit scan --strict --redact path/to/bids/\nedf-privacy-audit databom path/to/bids/ -o databom.cdx.json --strict --redact-paths"),
      h("pre", { class: "snip" }, "# .github/workflows/privacy.yml\n- uses: MACVXACE/edf-privacy-audit@v2.1.0\n  with:\n    path: bids/\n    strict: \"true\"\n    redact-paths: \"true\""),
      h("p", { class: "small muted" }, "scrub, --keep-vocab and --redact-paths need v2.1.0 on PyPI and the v2.1.0 tag; until then the latest published release is 2.0.2.")),
  );
}
