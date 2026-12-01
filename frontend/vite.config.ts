import { fileURLToPath, URL } from 'node:url'

import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import vueDevTools from 'vite-plugin-vue-devtools'
import tailwindcss from '@tailwindcss/vite'

export default defineConfig({
  plugins: [
    vue(),
    tailwindcss(),
    // vue-devtools instruments every component and adds HMR overhead. The e2e
    // harness (which sets POSTERNPROXY_DEV_API) runs on constrained CI runners
    // where that overhead causes first-interaction timeouts, so skip it there;
    // ordinary `npm run dev` keeps it.
    ...(process.env.POSTERNPROXY_DEV_API ? [] : [vueDevTools()]),
  ],
  resolve: {
    alias: {
      '@': fileURLToPath(new URL('./src', import.meta.url))
    },
  },
  server: {
    port: 3000,
    proxy: {
      '/api': { target: process.env.POSTERNPROXY_DEV_API ?? 'http://localhost:81', changeOrigin: true },
      '/ws': { target: process.env.POSTERNPROXY_DEV_API ?? 'http://localhost:81', ws: true, changeOrigin: true },
    },
  },
  // `vite preview` (used by the e2e harness to serve a production build) needs
  // its own proxy; it does not inherit `server.proxy`.
  preview: {
    proxy: {
      '/api': { target: process.env.POSTERNPROXY_DEV_API ?? 'http://localhost:81', changeOrigin: true },
      '/ws': { target: process.env.POSTERNPROXY_DEV_API ?? 'http://localhost:81', ws: true, changeOrigin: true },
    },
  },
})
