import { defineConfig } from 'vite';

export default defineConfig({
  base: '/onboarding/',
  build: {
    outDir: '../DotVault.Server/wwwroot/onboarding',
    emptyOutDir: true,
    sourcemap: false,
    target: 'es2022',
  },
  server: {
    port: 5173,
    proxy: {
      '/api/onboarding': 'http://localhost:5000',
      '/health': 'http://localhost:5000',
    },
  },
});
