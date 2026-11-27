import { glob } from 'astro/loaders'
import { defineCollection } from 'astro:content'
import { z } from 'astro/zod'

const log = defineCollection({
  loader: glob({ pattern: '**/*.md', base: './src/content/log' }),
  schema: z.object({
    title: z.string(),
    date: z.coerce.date(),
    category: z.enum(['pwn', 'web', 'rev', 'crypto']),
    event: z.string(),
    standfirst: z.string(),
    summary: z.string(),          // one line for the index rows
    flags: z.string().optional(), // e.g. "4 of 4"
    draft: z.boolean().optional(),
  }),
})

export const collections = { log }
