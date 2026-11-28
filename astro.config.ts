import { defineConfig } from 'astro/config'
import sitemap from '@astrojs/sitemap'

// Custom domain w6rst.me, served at the root of the domain.
export default defineConfig({
  site: 'https://w6rst.me',
  base: '/',
  integrations: [sitemap()],
  server: { port: 4321, host: true },
  devToolbar: { enabled: false },
  markdown: {
    // highlight manually with the .code markup so the paper theme stays intact
    syntaxHighlight: false,
  },
})
