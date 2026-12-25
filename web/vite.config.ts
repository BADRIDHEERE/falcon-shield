import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// assetsInlineLimit 0: the content security policy allows files from this site only.
export default defineConfig({ plugins: [react()], build: { assetsInlineLimit: 0 } });
