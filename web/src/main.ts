import "./ui/styles.css";
import pkg from "../package.json";
import { mountAuditor } from "./ui/auditor";
import { mountCensus } from "./ui/census";
import { h } from "./ui/dom";
import { mountMatrix } from "./ui/matrix";
import { RULESET } from "./engine/rules";
import { mountAbout } from "./ui/about";

const tabs: [string, string, (el: HTMLElement) => void][] = [
  ["audit", "1 · Live auditor & scrubber", mountAuditor],
  ["matrix", "2 · 7-tool leak matrix", mountMatrix],
  ["census", "3 · OpenNeuro census", mountCensus],
  ["about", "About · limits · benchmarks", mountAbout],
];

const app = document.getElementById("app")!;
const panes = new Map<string, HTMLElement>();
const nav = h("nav", { class: "tabs", role: "tablist" });
const main = h("main", {});
app.append(
  h("header", { class: "top" }, h("h1", {}, "EDF-PRIVACY-AUDIT"),
    h("span", { class: "meta" }, `v${pkg.version} · ruleset ${RULESET} · zero-upload · CSP connect-src 'none'`),
    h("span", { class: "meta" }, "binary-layer metadata & annotation auditor · spec-preserving scrubber · CycloneDX 1.7 DataBOM")),
  nav, main);

function show(id: string) {
  for (const b of nav.querySelectorAll("button")) b.setAttribute("aria-selected", String(b.dataset.tab === id));
  for (const [k, el] of panes) el.hidden = k !== id;
  if (location.hash !== `#${id}`) history.replaceState(null, "", `#${id}`);
}

for (const [id, label, mount] of tabs) {
  const pane = h("div", { role: "tabpanel", id: `pane-${id}` });
  panes.set(id, pane);
  main.append(pane);
  mount(pane);
  const b = h("button", { role: "tab", onclick: () => show(id) }, label);
  b.dataset.tab = id;
  nav.append(b);
}
show(tabs.some(([id]) => `#${id}` === location.hash) ? location.hash.slice(1) : "audit");
