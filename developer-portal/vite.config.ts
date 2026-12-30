import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

export default defineConfig({
  // Outside node_modules: the AppHost's installers run `npm ci`, which would
  // wipe Vite's dependency pre-bundling on every start.
  cacheDir: '.vite',
  plugins: [react()],
  worker: {
    // Vite 8 defaults worker bundles to iife, which breaks code-splitting
    // for monaco-graphql's graphql.worker in the production build.
    format: 'es',
  },
  server: {
    port: 9003,
    // Fail instead of moving to the next free port: the other apps link here.
    strictPort: true,
    host: true,
    watch: {
      usePolling: process.env.CHOKIDAR_USEPOLLING === 'true',
    },
    proxy: {
      '/api/dev': {
        target: process.env.DEV_API_TARGET ?? 'http://localhost:9407',
        rewrite: (p) => p.replace(/^\/api\/dev/, ''),
        changeOrigin: true,
        // SSE: don't buffer — events must hit the browser as they arrive.
        configure: (proxy) => {
          proxy.on('proxyRes', (proxyRes) => {
            if (proxyRes.headers['content-type']?.includes('text/event-stream')) {
              delete proxyRes.headers['content-length']
              proxyRes.headers['cache-control'] = 'no-cache'
            }
          })
        },
      },
      '/portal-api': {
        target: process.env.PORTAL_API_TARGET ?? 'http://localhost:9405',
        rewrite: (p) => p.replace(/^\/portal-api/, ''),
        changeOrigin: true,
      },
      '/dvtp-api': {
        target: process.env.DVTP_API_TARGET ?? 'http://localhost:9406',
        rewrite: (p) => p.replace(/^\/dvtp-api/, ''),
        changeOrigin: true,
      },
      '/ir-api': {
        target: process.env.IR_API_TARGET ?? 'http://localhost:9410',
        rewrite: (p) => p.replace(/^\/ir-api/, ''),
        changeOrigin: true,
      },
      '/eudi-api': {
        target: process.env.EUDI_API_TARGET ?? 'http://localhost:9409',
        rewrite: (p) => p.replace(/^\/eudi-api/, ''),
        changeOrigin: true,
      },
      '/eudi-offers.json': {
        target: process.env.EUDI_API_TARGET ?? 'http://localhost:9409',
        changeOrigin: true,
      },
      // The bron-playground queries these same-origin, so the browser needs
      // no published bron-port and the servers need no CORS. One route per
      // bronprofiel — the paths match `graphqlPath` in src/data/bronnen.ts.
      '/bron-api/bd': {
        target: process.env.BD_GRAPHQL_TARGET ?? 'http://graphql-server:4000',
        rewrite: (p) => p.replace(/^\/bron-api\/bd/, ''),
        changeOrigin: true,
      },
      '/bron-api/brp': {
        target: process.env.BRP_GRAPHQL_TARGET ?? 'http://brp-graphql-server:4001',
        rewrite: (p) => p.replace(/^\/bron-api\/brp/, ''),
        changeOrigin: true,
      },
      '/bron-api/lvg': {
        target: process.env.LVG_GRAPHQL_TARGET ?? 'http://lvg-graphql-server:4008',
        rewrite: (p) => p.replace(/^\/bron-api\/lvg/, ''),
        changeOrigin: true,
      },
    },
  },
})
