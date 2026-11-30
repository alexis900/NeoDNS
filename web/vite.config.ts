import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

const root = fileURLToPath(new URL('.', import.meta.url));

export default defineConfig({
  base: process.env.VITE_BASE ?? '/',
  resolve: {
    alias: {
      '@neoui/react': `${root}vendor/neoui/packages/react/src/index.ts`,
      '@neoui/tokens': `${root}vendor/neoui/packages/tokens/src/index.ts`,
    },
  },
  server: {
    proxy: {
      '/v1': 'http://127.0.0.1:8081',
      '/healthz': 'http://127.0.0.1:8081',
    },
  },
  build: {
    outDir: 'dist',
    emptyOutDir: true,
  },
});
