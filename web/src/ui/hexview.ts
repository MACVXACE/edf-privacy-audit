// Byte-exact hex/ASCII inspector. Renders one window of the file and highlights finding spans inside it.
import { h } from "./dom";

export interface Region { start: number; bytes: Uint8Array; title: string }

export function hexView(region: Region, highlights: [number, number][]): HTMLElement {
  const pre = h("div", { class: "hex", role: "region", "aria-label": region.title });
  const { start, bytes } = region;
  const hl = (o: number) => highlights.some(([a, l]) => o >= a && o < a + l);
  for (let row = 0; row < bytes.length; row += 16) {
    const line = h("div");
    line.append(h("span", { class: "off" }, (start + row).toString().padStart(10, " ") + "  "));
    for (let i = 0; i < 16; i++) {
      const o = start + row + i;
      if (row + i >= bytes.length) {
        line.append("   ");
        continue;
      }
      const b = bytes[row + i];
      line.append(h("span", { class: hl(o) ? "h" : b === 0 ? "z" : "" }, b.toString(16).padStart(2, "0")), " ");
    }
    line.append(" ");
    for (let i = 0; i < 16 && row + i < bytes.length; i++) {
      const o = start + row + i;
      const b = bytes[row + i];
      const ch = b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : b === 0x14 ? "¶" : b === 0x15 ? "·" : ".";
      line.append(h("span", { class: hl(o) ? "h" : b === 0 ? "z" : "" }, ch));
    }
    pre.append(line);
  }
  return pre;
}
