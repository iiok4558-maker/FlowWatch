import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

function resolveVersion() {
  const fromEnv = process.env.FLOWWATCH_V2_VERSION?.trim()
  if (fromEnv) return fromEnv
  try {
    return readFileSync(resolve(__dirname, '../VERSION'), 'utf8').trim() || 'dev'
  } catch {
    return 'dev'
  }
}

export default defineConfig({
  plugins: [react()],
  define: {
    __FLOWWATCH_VERSION__: JSON.stringify(resolveVersion()),
  },
  build: {
    outDir: '../internal/webui/dist',
    emptyOutDir: true,
  },
  server: {
    port: 5173,
    proxy: {
      '/api': 'http://127.0.0.1:61767',
      '/bootstrap': 'http://127.0.0.1:61767',
    },
  },
})
