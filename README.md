# Field notes

A CTF writeup blog. Paper, ink, and one seal of cinnabar.

Built with [Astro](https://astro.build). Posts are Markdown files in
`src/content/log/`, one file per writeup.

## Commands

| command           | does                                            |
| ----------------- | ----------------------------------------------- |
| `npm install`     | install dependencies                            |
| `npm run dev`     | dev server at http://localhost:4321             |
| `npm run build`   | type-check, then build `dist/`                  |
| `npm run preview` | serve the built site                            |
| `npm run check`   | type-check only                                 |

## Adding a writeup

Create `src/content/log/<slug>.md`:

```yaml
---
title: A heap note in 12 lines
date: 2026-11-20
category: pwn          # pwn | web | rev | crypto
event: LakeCTF quals 2026
standfirst: One sentence under the title.
summary: One line for the index row.
flags: 4 of 4          # optional
---
```

Then write the body. `##` headings become the article's contents list and get
numbered automatically. Use `<div class="note">` and `<div class="code">` for
callouts and code blocks so they keep the paper styling.

**Inside `<pre><code>`, never leave a truly blank line.** Markdown ends an HTML
block at a blank line, so everything after it gets re-parsed as Markdown and your
`<span>` tags show up as literal text. Put `<!-- -->` on its own line where you
want visual whitespace instead; it renders as nothing and keeps the block intact.

## Deployment

Pushed to `main` → GitHub Actions builds and publishes to GitHub Pages
(`.github/workflows/deploy.yml`).

`astro.config.ts` pins the custom domain:

```ts
site: 'https://w6rst.me'
base: '/'
```

`public/CNAME` holds `w6rst.me`, so GitHub Pages keeps the custom domain bound
across deployments.
