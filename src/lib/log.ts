import { getCollection, type CollectionEntry } from 'astro:content'

export type LogEntry = CollectionEntry<'log'>

export async function getAllLogs(): Promise<LogEntry[]> {
  const entries = await getCollection('log', ({ data }) => !data.draft)
  return entries.sort((a, b) => b.data.date.valueOf() - a.data.date.valueOf())
}

export async function getLatestLog(): Promise<LogEntry | undefined> {
  return (await getAllLogs())[0]
}

export function flagCount(flags?: string): { on: number; total: number } {
  if (!flags) return { on: 0, total: 0 }
  const m = flags.match(/(\d+)\s*of\s*(\d+)/)
  return m ? { on: Number(m[1]), total: Number(m[2]) } : { on: 0, total: 0 }
}

export function isoDate(d: Date): string {
  return d.toISOString().slice(0, 10)
}

/** 11·20, the compact style used in the recent list */
export function monthDay(d: Date): string {
  return isoDate(d).slice(5, 10).replaceAll('-', '·')
}

/** 2026·11·20, the date style the log rows use */
export function shortDate(d: Date): string {
  return isoDate(d).replaceAll('-', '·')
}
