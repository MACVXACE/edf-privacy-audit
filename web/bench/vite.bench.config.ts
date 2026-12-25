import { defineConfig } from "vite";

// Bundles a Node benchmark entry: BENCH_ENTRY=bench/sha-node.ts npx vite build --config bench/vite.bench.config.ts
const entry = process.env.BENCH_ENTRY ?? "bench/scan-node.ts";
export default defineConfig({
  build: {
    outDir: "bench/dist",
    emptyOutDir: false,
    target: "node22",
    ssr: entry,
    rollupOptions: { output: { entryFileNames: entry.split("/").pop()!.replace(/\.ts$/, ".mjs") } },
  },
});
