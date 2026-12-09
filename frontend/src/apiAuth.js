// In-memory only: never embed the administrator token in the frontend build.
let token = ''

export function setApiToken(value) {
  token = value
}

export function apiFetch(url, options = {}) {
  if (typeof url !== 'string' || !url.startsWith('/api/')) {
    throw new Error('Percorso API locale non valido')
  }
  const headers = new Headers(options.headers)
  if (token) headers.set('X-API-Token', token)
  return fetch(url, { ...options, headers, cache: 'no-store', redirect: 'error' })
}
