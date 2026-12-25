import type { Plugin } from "vite";
import { defineConfig } from "vitest/config";

/** The CSP is injected into the built page only: the dev server needs inline scripts and a websocket. */
export const CSP =
  "default-src 'self'; connect-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; " +
  "object-src 'none'; base-uri 'none'; form-action 'none'";

function cspMeta(): Plugin {
  return {
    name: "csp-meta",
    apply: "build",
    transformIndexHtml() {
      return [{ tag: "meta", attrs: { "http-equiv": "Content-Security-Policy", content: CSP }, injectTo: "head-prepend" }];
    },
  };
}

export default defineConfig({
  base: "/edf-privacy-audit/",
  plugins: [cspMeta()],
  build: { outDir: "dist", assetsInlineLimit: 0, sourcemap: false, modulePreload: { polyfill: false } },
  test: { environment: "node", testTimeout: 30000, include: ["test/**/*.test.ts"] },
});
