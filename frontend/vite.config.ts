import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  server: {
    host: "127.0.0.1",
    port: 5173,
    // The gateway, so development uses the same routes as production.
    proxy: { "/api": { target: "http://127.0.0.1:3000", ws: true } },
  },
});
