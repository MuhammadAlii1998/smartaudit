import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Tauri serves the built files; the dev server is only used by `tauri dev`.
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: { port: 1420, strictPort: true },
  build: { target: "es2022", sourcemap: false },
});
