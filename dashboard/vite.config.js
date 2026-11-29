import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// The built dashboard goes inside the Python package, so iast-server can serve it without Node.
export default defineConfig({
  plugins: [vue()],
  build: {
    outDir: '../iast_server/static',
    emptyOutDir: true,
  },
  server: {
    proxy: { '/api': 'http://127.0.0.1:8800' },
  },
})
