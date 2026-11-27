// Internal links must survive a GitHub Pages subpath. Import this instead of
// hard-coding "/" so `base` is applied in one place.
export function href(path: string): string {
  const base = import.meta.env.BASE_URL.replace(/\/$/, '')
  return `${base}/${path.replace(/^\//, '')}`
}
