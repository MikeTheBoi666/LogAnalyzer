// Keep API requests same-origin and avoid caching or redirects.
export function apiFetch(url, options = {}) {
  if (typeof url !== 'string' || !url.startsWith('/api/')) {
    throw new Error('Percorso API locale non valido')
  }
  const headers = new Headers(options.headers)
  return fetch(url, { ...options, headers, cache: 'no-store', redirect: 'error' })
}
