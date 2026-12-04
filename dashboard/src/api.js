async function request(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { 'Content-Type': 'application/json', ...(options.headers || {}) },
  })
  if (!response.ok) {
    const body = await response.json().catch(() => null)
    throw new Error(body?.error || `${response.status} ${response.statusText}`)
  }
  return response.json()
}

function withService(path, service) {
  const params = new URLSearchParams()
  if (service) params.set('service', service)
  return `${path}?${params}`
}

export const getSummary = (service) => request(withService('/api/summary', service))
export const getMap = (service) => request(withService('/api/map', service))

export function getActivity(service, windowKey = 'auto') {
  const params = new URLSearchParams()
  if (service) params.set('service', service)
  if (windowKey && windowKey !== 'auto') params.set('window', windowKey)
  return request(`/api/activity?${params}`)
}

// Findings matching the given filters (supports view=vulnerabilities for folded rows).
export function getFindings(filters) {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(filters)) if (value) params.set(key, value)
  return request(`/api/findings?${params}`)
}

export function setStatus(id, status, note = '') {
  return request(`/api/findings/${id}`, { method: 'PATCH', body: JSON.stringify({ status, note }) })
}

export function bulkSetStatus(ids, status, note = '') {
  return request('/api/findings/bulk', { method: 'POST', body: JSON.stringify({ ids, status, note }) })
}

export const getFinding = (id) => request(`/api/findings/${id}`)

export function addNote(id, text) {
  return request(`/api/findings/${id}/notes`, { method: 'POST', body: JSON.stringify({ text }) })
}

export function deleteNote(findingId, noteId) {
  return request(`/api/findings/${findingId}/notes/${noteId}`, { method: 'DELETE' })
}

export function deleteService(service) {
  return request(`/api/services/${encodeURIComponent(service)}`, { method: 'DELETE' })
}

export function getPolicies() {
  return request('/api/policies')
}

export function getPolicyDetail(service = '*') {
  const target = service || '*'
  return request(`/api/policy/${encodeURIComponent(target)}`)
}

export function savePolicy(service, payload) {
  const target = service || '*'
  return request(`/api/policy/${encodeURIComponent(target)}`, {
    method: 'PUT',
    body: JSON.stringify(payload),
  })
}

export function deletePolicy(service) {
  const target = service || '*'
  return request(`/api/policy/${encodeURIComponent(target)}`, { method: 'DELETE' })
}

export function getWebhooks() {
  return request('/api/webhooks')
}

export function createWebhook(payload) {
  return request('/api/webhooks', { method: 'POST', body: JSON.stringify(payload) })
}

export function updateWebhook(id, payload) {
  return request(`/api/webhooks/${id}`, { method: 'PUT', body: JSON.stringify(payload) })
}

export function deleteWebhook(id) {
  return request(`/api/webhooks/${id}`, { method: 'DELETE' })
}

export function testWebhook(id) {
  return request(`/api/webhooks/${id}/test`, { method: 'POST', body: JSON.stringify({}) })
}

export function getWebhookDeliveries(id, limit = 20) {
  return request(`/api/webhooks/${id}/deliveries?limit=${limit}`)
}

export function exportUrl(format, filters) {
  const params = new URLSearchParams({ format })
  for (const [key, value] of Object.entries(filters)) if (value) params.set(key, value)
  return `/api/export?${params}`
}

export function getEvents(service, limit = 40, since = 0) {
  const params = new URLSearchParams({ limit })
  if (service) params.set('service', service)
  if (since > 0) params.set('since', String(Math.floor(since)))
  return request(`/api/events?${params}`)
}

// Server-sent events. Calls onReports(list, oldest first) with each batch of new reports, and
// onState('live' | 'reconnecting') as the connection comes and goes. The browser reconnects by
// itself after a dropped connection; after an HTTP error it gives up, so this tries again later.
// Returns a function that closes the stream.
export function listen({ onReports, onState }) {
  let source = null
  let retry = null
  let stopped = false
  const connect = () => {
    source = new EventSource('/api/stream')
    source.onopen = () => onState('live')
    source.onerror = () => {
      onState('reconnecting')
      if (source.readyState === EventSource.CLOSED && !stopped) {
        clearTimeout(retry)
        retry = setTimeout(connect, 5000)
      }
    }
    source.addEventListener('reports', (event) => {
      let reports
      try {
        reports = JSON.parse(event.data)
      } catch {
        return
      }
      if (Array.isArray(reports)) onReports(reports)
    })
  }
  if (typeof EventSource === 'undefined') {
    onState('reconnecting')
    return () => {}
  }
  connect()
  return () => {
    stopped = true
    clearTimeout(retry)
    source?.close()
  }
}
