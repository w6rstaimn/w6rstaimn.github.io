// The ./ctfs tree. One entry per competition; challenges either point at a
// writeup by its slug in src/content/log, or are just a name (not written yet).
//
// To add a competition, append an object. To add a challenge with a writeup,
// use { slug: '<file name without .md>' }. The page fails the build if a slug
// does not exist, so a typo cannot ship silently.

export type CtfCategory =
  | 'pwn'
  | 'web'
  | 'rev'
  | 'crypto'
  | 'forensics'
  | 'misc'
  | 'osint'
  | 'hardware'

export type Challenge = { slug: string } | { name: string }

export interface CategoryGroup {
  category: CtfCategory
  challenges: Challenge[]
}

export interface Competition {
  name: string
  categories: CategoryGroup[]
}

// Newest first, same ordering as the log.
export const ctfs: Competition[] = [
  {
    name: 'N0v4CTF 2026',
    categories: [
      {
        category: 'pwn',
        challenges: [
          { slug: 'eazy-eazy-eazy-men' },
          { slug: 'echo-chamber' },
          { slug: 'gate-gate-gate' },
          { slug: 'mini-vm' },
          { slug: 'no-love' },
          { slug: 'no-win' },
          { slug: 'byoc' },
          { slug: 'logbook' },
          { slug: 'note-manager' },
          { slug: 'portal-gate' },
        ],
      },
    ],
  },
  {
    name: 'IBOH CTF 2025',
    categories: [
      {
        category: 'pwn',
        challenges: [{ slug: 'lame-notetaker-2' }],
      },
    ],
  },
  {
    name: 'RE:UN10N CTF 2025',
    categories: [
      {
        category: 'pwn',
        challenges: [{ slug: 'oldschool' }, { slug: 'mmorpg' }, { slug: 'asr' }],
      },
    ],
  },
]
