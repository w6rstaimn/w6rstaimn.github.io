import { glob } from 'astro/loaders'
import { defineCollection } from 'astro:content'
import { z } from 'astro/zod'

const checksec = z.object({
  relro: z.enum(['Full', 'Partial', 'None']).optional(),
  canary: z.boolean().optional(),
  nx: z.boolean().optional(),
  pie: z.boolean().optional(),
  rpath: z.string().optional(),   // "none" or the actual path
  runpath: z.string().optional(),
  fortify: z.boolean().optional(),
})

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
    // optional challenge card / checksec card, both hidden when absent
    solver: z.string().optional(),
    points: z.number().optional(),
    authors: z.array(z.string()).optional(),
    files: z.array(z.string()).optional(),
    connection: z.string().optional(),
    checksec: checksec.optional(),
  }),
})

export const collections = { log }
