import react from "@vitejs/plugin-react";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";

// Standalone browser account recovery portal, served at /recovery/ with its
// own build output and no dependency on the /admin/ console bundle.
export default defineConfig({
  root: fileURLToPath(new URL("./recovery", import.meta.url)),
  base: "/recovery/",
  publicDir: false,
  plugins: [react()],
  build: {
    outDir: fileURLToPath(new URL("./dist-recovery", import.meta.url)),
    emptyOutDir: true,
  },
});
