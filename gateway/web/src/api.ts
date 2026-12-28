import type { APIError, ConnectivityResponse, ControlConfig, DevicePolicyDocument, DevicesResponse, DeviceTraffic, Diagnostics, GatewayPlan, LocalRouting, LocalRoutingMode, NetworkInterfacesResponse, Operation, Overview, PolicySet, ProxyGroup, ProxyHealthSnapshot, ProxyHealthTestResponse, Source } from './types'
import type { RouterAuthStatus, RouterSettings, BatchProxyResult, ProxyResult, GatewayAction, LedgerSnapshot, ProvidersResponse, TrafficWindow, WebDevices, WebLogs, WebOverview, WebSession, WebSettings } from './types'

export class RequestError extends Error {
  constructor(public status: number, public code: string, message: string) {
    super(message)
  }
}

export const authenticationRequiredEvent = 'opensurge:authentication-required'

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, {
    credentials: 'same-origin',
    ...init,
    headers: init?.body instanceof FormData ? init.headers : { 'Content-Type': 'application/json', ...init?.headers },
  })
  if (!response.ok) {
    let payload: APIError & { blocker_code?: string; blocker_reason?: string } = {}
    try { payload = await response.json() as APIError } catch { /* response was not JSON */ }
    const code = payload?.blocker_code || payload?.error?.code || 'request_failed'
    if (response.status === 401 && code !== 'router_auth_failed') window.dispatchEvent(new Event(authenticationRequiredEvent))
    throw new RequestError(response.status, code, payload?.blocker_reason || payload?.error?.message || payload?.message || response.statusText)
  }
  // Older embedded servers return the SPA shell for unknown API paths.
  if (response.headers?.get('Content-Type')?.includes('text/html')) {
    throw new RequestError(404, 'api_unavailable', 'API endpoint unavailable')
  }
  return response.status === 204 ? undefined as T : response.json() as Promise<T>
}

export const api = {
  overview: () => request<Overview>('/api/v1/overview'),
  config: () => request<ControlConfig>('/api/v1/config'),
  networkInterfaces: () => request<NetworkInterfacesResponse>('/api/v1/network/interfaces'),
  saveConfig: (config: ControlConfig) => request<ControlConfig>('/api/v1/config', { method: 'PUT', headers: { 'If-Match': `"${config.revision}"` }, body: JSON.stringify(config) }),
  gateway: (action: 'start' | 'stop' | 'reload' | 'restart-mihomo') => request<Operation>(`/api/v1/gateway/${action}`, { method: 'POST', headers: { 'Idempotency-Key': crypto.randomUUID() } }),
  operation: (id: string) => request<Operation>(`/api/v1/operations/${encodeURIComponent(id)}`),
  gatewayPlan: (routerDHCPDisabled = false) => request<GatewayPlan>('/api/v1/gateway/plan', { method: 'POST', body: JSON.stringify({ router_dhcp_disabled: routerDHCPDisabled }) }),
  recovery: (stage: string) => request('/api/v1/recovery', { method: 'POST', body: JSON.stringify({ stage }) }),
  prepareRecovery: () => request('/api/v1/recovery/prepare', { method: 'POST', body: JSON.stringify({}) }),
  discardRecovery: () => request('/api/v1/recovery/discard', { method: 'POST' }),
  abandonTakeover: () => request('/api/v1/recovery/abandon-takeover', { method: 'POST' }),
  applyStatic: () => request('/api/v1/network/apply-static', { method: 'POST' }),
  probeDHCP: () => request('/api/v1/network/dhcp-probe', { method: 'POST' }),
  confirmRouterRestored: () => request('/api/v1/recovery/router-restored', { method: 'POST' }),
  finishRecoveryManually: () => request('/api/v1/recovery/manual-finish', { method: 'POST', body: JSON.stringify({ router_dhcp_restored_confirmed: true }) }),
  finishRecoveryKeepingStatic: () => request('/api/v1/recovery/keep-static', { method: 'POST', body: JSON.stringify({ keep_static_confirmed: true }) }),
  restoreMacDHCP: () => request('/api/v1/network/restore-dhcp', { method: 'POST' }),
  validateClient: (clientIPv4: string, ipv6Acknowledged: boolean) => request('/api/v1/recovery/client-validated', { method: 'POST', body: JSON.stringify({ client_ipv4: clientIPv4, gateway_dns_confirmed: true, no_explicit_proxy_confirmed: true, ipv6_bypass_warning_confirmed: ipv6Acknowledged }) }),
  skipClientValidation: () => request('/api/v1/recovery/client-validation-skip', { method: 'POST', body: JSON.stringify({ skip_confirmed: true }) }),
  sources: () => request<{ revision: string; sources: Source[] }>('/api/v1/sources'),
  importURL: (name: string, url: string) => request<Source>('/api/v1/sources', { method: 'POST', body: JSON.stringify({ name, kind: 'mihomo_profile', url }) }),
  importFile: (file: File) => {
    const data = new FormData()
    data.set('file', file)
    data.set('name', file.name)
    data.set('kind', 'mihomo_profile')
    return request<Source>('/api/v1/sources', { method: 'POST', body: data })
  },
  refreshSource: (id: string) => request<Source>(`/api/v1/sources/${id}/refresh`, { method: 'POST' }),
  applySource: (id: string, revision: string) => request<Source>(`/api/v1/sources/${id}/apply`, { method: 'POST', headers: { 'If-Match': `"${revision}"` } }),
  devices: () => request<DevicesResponse>('/api/v1/devices'),
  deviceTraffic: (signal?: AbortSignal) => request<DeviceTraffic>('/api/v1/device-traffic', { signal }),
  devicePolicy: () => request<DevicePolicyDocument>('/api/v1/device-policy'),
  saveDevicePolicy: (policy: PolicySet, revision: string) => request<DevicePolicyDocument>('/api/v1/device-policy', { method: 'PUT', headers: { 'If-Match': `"${revision}"` }, body: JSON.stringify(policy) }),
  policies: () => request<{ groups: ProxyGroup[] }>('/api/v1/policies'),
  selectPolicy: (group: string, policy: string) => request(`/api/v1/policies/${encodeURIComponent(group)}/selection`, { method: 'POST', body: JSON.stringify({ policy }) }),
  localRouting: () => request<LocalRouting>('/api/v1/local-routing'),
  setLocalRouting: (mode: LocalRoutingMode, globalPolicy?: string) => request<LocalRouting>('/api/v1/local-routing', { method: 'POST', body: JSON.stringify({ mode, global_policy: globalPolicy }) }),
  selectDevicePolicy: (device: string, slot: string, policy: string) => request(`/api/v1/devices/${encodeURIComponent(device)}/selectors/${encodeURIComponent(slot)}`, { method: 'POST', body: JSON.stringify({ policy }) }),
  proxyHealth: () => request<ProxyHealthSnapshot>('/api/v1/proxy-health'),
  testProxyHealth: (names: string[]) => request<ProxyHealthTestResponse>('/api/v1/proxy-health/tests', { method: 'POST', body: JSON.stringify({ names }) }),
  connectivity: () => request<ConnectivityResponse>('/api/v1/connectivity'),
  testConnectivity: (targetIDs: string[] = []) => request<ConnectivityResponse>('/api/v1/connectivity/tests', { method: 'POST', body: JSON.stringify({ target_ids: targetIDs }) }),
  refreshProvider: (name: string) => request(`/api/v1/providers/${encodeURIComponent(name)}/refresh`, { method: 'POST' }),
  diagnostics: () => request<Diagnostics>('/api/v1/diagnostics'),
}

export async function waitForOperation(id: string, timeoutMs = 180_000): Promise<Operation> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const operation = await api.operation(id)
    if (operation.state === 'succeeded') return operation
    if (operation.state === 'failed') throw new Error(operation.error || `${operation.kind} failed`)
    await new Promise(resolve => window.setTimeout(resolve, 500))
  }
  throw new Error('Gateway operation timed out')
}

type JsonBody = Record<string, string | boolean | string[]>

let csrfToken: string | undefined

function rememberSession(session: WebSession) {
  csrfToken = session.authenticated || session.setup_authorized ? session.csrf_token : undefined
  return session
}

async function session() {
  csrfToken = undefined
  return rememberSession(await request<WebSession>('/api/v1/auth/session', { cache: 'no-store' }))
}

const v2 = '/api/v1/v2'

async function post<T>(path: string, body?: JsonBody, headers?: Record<string, string>, signal?: AbortSignal): Promise<T> {
  if (!csrfToken) await session()
  if (!csrfToken) throw new Error('CSRF token unavailable')
  return request<T>(path, {
    method: 'POST',
    headers: { ...headers, 'X-CSRF-Token': csrfToken },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  })
}

async function traffic(window: TrafficWindow, signal?: AbortSignal): Promise<LedgerSnapshot> {
  try {
    return await request<LedgerSnapshot>(`${v2}/traffic?window=${window}`, { signal })
  } catch (error) {
    if (!(error instanceof RequestError) || ![404, 405, 501].includes(error.status)) throw error
    const legacy = await api.deviceTraffic(signal)
    if (window === '24h') return { fallback: true, coverage_note: '旧版接口只提供活跃连接数据，无法统计 24 小时历史。' }
    return {
      fallback: true,
      sampled_at: legacy.sampled_at,
      totals: legacy.gateway_rates,
      devices: legacy.devices.map(device => ({
        ...device, name: device.name || device.hostname, download: device.download_rate, upload: device.upload_rate,
      })),
      coverage_note: '旧版接口仅统计活跃连接，出口分类和主机／应用归因不可用。',
    }
  }
}

export interface ReconciliationReport {
  operation_id?: string
  checked_at?: string
  router_read_ok?: boolean
  router_dhcp_matches_original?: boolean
  router_gateway?: string
  router_pool?: string
  expected_gateway?: string
  expected_pool?: string
  mac_restored?: boolean
  gateway_state?: string
  legacy_clients?: string[]
  reserved_conflict?: boolean
  can_confirm_restore?: boolean
  can_cancel_drain?: boolean
  can_resume_drain?: boolean
  diffs?: string[]
}

export interface Deployment extends RouterSettings {
  state: string
  deployment_state?: string
  machine_state?: string
  gateway_state?: string
  gateway_state_label?: string
  vpn_state?: string
  vpn_state_label?: string
  operation_id?: string
  generation?: number
  desired_state?: string
  message: string
  details: string[]
  token?: string
  canDeploy: boolean
  canRestore?: boolean
  can_restore?: boolean
  canCancelDrain?: boolean
  can_cancel_drain?: boolean
  canReconcile?: boolean
  can_reconcile?: boolean
  canConfirmRestore?: boolean
  can_confirm_restore?: boolean
  needs_migration?: boolean
  migration_available?: boolean
  progress?: number
  current_step?: string
  can_deploy?: boolean
  canEnableAll?: boolean
  auth_required?: boolean
  phase?: string
  steps?: string[]
  deployed_at?: string
  first_deployed_at?: string
  last_deployed_at?: string
  updated_at?: string
  router?: string
  gateway?: string
  dhcp?: string
  dns?: string
  ipv4_status?: string
  ipv6_status?: string
  ipv6_policy?: string
  ipv6_status_report?: import('./types').IPv6StatusReport
  router_ipv6_status?: string
  system_record_legacy?: boolean
  router_verified?: boolean
  router_verified_at?: string
  blocker_code?: string
  blocker_reason?: string
  next_step?: string
  pool_shrunk?: boolean
  reserved_ips?: string[]
  pending_lease_clients?: string[]
  legacy_clients?: string[]
  drain_attempts?: number
  drain_next_check_at?: string
  drain_started_at?: string
  auto_drain_active?: boolean
  recovery_attempts?: number
  recovery_exhausted?: boolean
  reconciliation?: ReconciliationReport
  stats?: Record<string,number>
}

export type DeploymentAction = 'preview' | 'deploy' | 'restore' | 'migrate' | 'cancel_drain' | 'reconcile' | 'confirm_restored'
const deploymentPath = '/api/v1/v2/deployment'

export const webApi = {
  deployment: (signal?: AbortSignal) => request<Deployment>(deploymentPath, { cache: 'no-store', signal }),
  routerAuth: () => request<RouterAuthStatus>(deploymentPath + '/auth', { cache: 'no-store' }),
  authorizeRouter: (password: string, saveToKeychain: boolean) =>
    post<RouterAuthStatus>(deploymentPath + '/auth', { router_password: password, save_to_keychain: saveToKeychain }),
  clearRouterAuth: async () => {
    if (!csrfToken) await session()
    if (!csrfToken) throw new Error('CSRF token unavailable')
    return request<void>(deploymentPath + '/auth', { method: 'DELETE', headers: { 'X-CSRF-Token': csrfToken } })
  },
  changeDeployment: (action: DeploymentAction, operationId?: string, signal?: AbortSignal) =>
    post<Deployment>(deploymentPath, { action, ...(action === 'deploy' && { auto_preview: true }), ...(operationId && { operation_id: operationId }) },
      operationId ? { 'Idempotency-Key': operationId } : undefined, signal),
  exportDiagnostics: () => request<Record<string, unknown>>(`${v2}/diagnostics/export`, { cache: 'no-store' }),
  session,
  clearSession: () => { csrfToken = undefined },
  login: async (passcode: string) => rememberSession(await request<WebSession>('/api/v1/auth/login', {
    method: 'POST',
    cache: 'no-store',
    headers: csrfToken ? { 'X-CSRF-Token': csrfToken } : undefined,
    body: JSON.stringify({ passcode }),
  })),
  setup: async (password: string, confirmPassword: string) => {
    if (!csrfToken) await session()
    return rememberSession(await request<WebSession>('/api/v1/auth/setup', {
      method: 'POST',
      cache: 'no-store',
      headers: csrfToken ? { 'X-CSRF-Token': csrfToken } : undefined,
      body: JSON.stringify({ password, confirm_password: confirmPassword }),
    }))
  },
  logout: async () => { await post('/api/v1/auth/logout'); csrfToken = undefined },
  quality: (signal?: AbortSignal) => request<import('./types').Quality>(v2 + '/quality', { signal }),
  alias: (id: string, alias: string) => post(v2 + '/devices/' + encodeURIComponent(id) + '/alias', { alias }),
  overview: (signal?: AbortSignal) => request<WebOverview>(`${v2}/overview`, { signal }),
  devices: (signal?: AbortSignal) => request<WebDevices>(`${v2}/devices`, { signal }),
  proxy: (id: string, enabled: boolean, identity?: { ip?: string; mac?: string; name?: string }) =>
    post<ProxyResult>(`${v2}/devices/${encodeURIComponent(id)}/proxy`, { enabled, ...identity }),
  resetPolicy: (id: string) =>
    post<{ ok: boolean; id: string; policy_source: string }>(`${v2}/devices/${encodeURIComponent(id)}/reset-policy`),
  batchProxy: (body: { enabled: boolean; all: boolean; device_ids?: string[]; reset_exceptions?: boolean }) =>
    post<BatchProxyResult>(`${v2}/devices/batch-proxy`, body),
  traffic,
  providers: (signal?: AbortSignal) => request<ProvidersResponse>(`${v2}/providers`, { signal }),
  refreshProviders: () => post(`${v2}/providers/refresh`),
  selectProvider: (provider_id: string) => post(`${v2}/providers/select`, { provider_id }),
  logs: (signal?: AbortSignal) => request<WebLogs>(`${v2}/logs`, { signal }),
  diagnostics: (signal?: AbortSignal) => request<Diagnostics>('/api/v1/diagnostics', { signal }),
  settings: (signal?: AbortSignal) => request<WebSettings>(`${v2}/settings`, { signal }),
  gateway: (action: GatewayAction) => post<Operation>(`/api/v1/gateway/${action}`, undefined, {
    'Idempotency-Key': globalThis.crypto.randomUUID?.() ?? Array.from(globalThis.crypto.getRandomValues(new Uint8Array(16)), byte => byte.toString(16).padStart(2, '0')).join(''),
  }),
}
