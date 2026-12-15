import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

const backend = process.env.SIMPUL_DEV_SERVER ?? 'http://127.0.0.1:8080'

export default defineConfig({
  base: '/app/',
  plugins: [react()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
  },
  server: {
    port: 5173,
    proxy: {
      '/v1': backend,
      '/login': backend,
      '/logout': backend,
    },
  },
})
