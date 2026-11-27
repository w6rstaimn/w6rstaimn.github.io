import { defineConfig } from 'astro/config'
import sitemap from '@astrojs/sitemap'

// User site repo (w6rstaimn.github.io) → served from the domain root.
export default defineConfig({
  site: 'https://w6rstaimn.github.io',
  base: '/',
  integrations: [sitemap()],
  server: { port: 4321, host: true },
  devToolbar: { enabled: false },
  markdown: {
    // highlight manually with the .code markup so the paper theme stays intact
    syntaxHighlight: false,
  },
})
