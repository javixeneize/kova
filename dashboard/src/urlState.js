// Keeps the dashboard's place in the URL: the open app (if any), its tab, the vulnerability
// filters, the chart window and the finding open in the drawer. Without an app, the same tabs show
// every app at once, and no tab at all is the applications home.

export const APP_VIEWS = ['overview', 'findings', 'attacks', 'stream', 'endpoints', 'map', 'crypto', 'policy', 'alerts']
export const GLOBAL_VIEWS = ['findings', 'attacks', 'stream', 'crypto', 'policy', 'alerts']
const WINDOWS = ['auto', '1h', '24h', '7d', '30d']
export const DEFAULT_WINDOW = '30d' // the charts show a month unless the URL asks for another window

export function readUrlState(defaults) {
  const params = new URLSearchParams(window.location.search)
  const service = params.get('service') ?? ''
  let view = params.get('view') ?? ''
  // Links from before the tabs: mode=rasp opened an app on its attack log.
  if (!view && ['rasp', 'attacks'].includes(params.get('mode'))) view = 'attacks'
  if (service) view = APP_VIEWS.includes(view) ? view : 'overview'
  else view = GLOBAL_VIEWS.includes(view) ? view : 'apps'

  const findingRaw = params.get('finding')
  const findingId = findingRaw && /^\d+$/.test(findingRaw) ? Number(findingRaw) : null
  const windowParam = params.get('window')
  return {
    view,
    findingId,
    windowKey: WINDOWS.includes(windowParam) ? windowParam : DEFAULT_WINDOW,
    filters: {
      service,
      environment: params.get('environment') ?? defaults.environment,
      severity: params.get('severity') ?? defaults.severity,
      rule: params.get('rule') ?? defaults.rule,
      status: params.has('status') ? params.get('status') : defaults.status,
      q: params.get('q') ?? defaults.q,
      path: params.get('path') ?? defaults.path,
      sink: params.get('sink') ?? defaults.sink,
      sort: params.get('sort') ?? defaults.sort,
      order: params.get('order') ?? defaults.order,
      apps: service ? '' : params.get('apps') ?? defaults.apps,
    },
  }
}

export function writeUrlState({ view, filters, windowKey, findingId }, defaults, push = false) {
  const params = new URLSearchParams()
  if (filters.service && view !== 'apps') {
    params.set('service', filters.service)
    if (view !== 'overview') params.set('view', view)
  } else if (view !== 'apps') {
    params.set('view', view)
  }

  // Without an app, the vulnerability and attack tables can be narrowed to some apps.
  if ((view === 'findings' || view === 'attacks') && !filters.service && filters.apps) params.set('apps', filters.apps)
  // Only the vulnerabilities table reads the other filters.
  if (view === 'findings') {
    if (filters.environment) params.set('environment', filters.environment)
    if (filters.severity) params.set('severity', filters.severity)
    if (filters.rule) params.set('rule', filters.rule)
    if (filters.status !== defaults.status) params.set('status', filters.status)
    if (filters.q) params.set('q', filters.q)
    if (filters.path) params.set('path', filters.path)
    if (filters.sink) params.set('sink', filters.sink)
    if (filters.sort && filters.sort !== defaults.sort) params.set('sort', filters.sort)
    if (filters.order) params.set('order', filters.order)
  }
  if (windowKey && windowKey !== DEFAULT_WINDOW) params.set('window', windowKey)
  if (findingId) params.set('finding', String(findingId))

  const qs = params.toString()
  const next = qs ? `${window.location.pathname}?${qs}` : window.location.pathname
  const current = `${window.location.pathname}${window.location.search}`
  if (next === current) return
  try {
    if (push) window.history.pushState(null, '', next)
    else window.history.replaceState(null, '', next)
  } catch {
    // ignore history errors in sandboxed iframes
  }
}
