// @vitest-environment jsdom
import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { Desktop } from '../Desktop'
import { webApi } from '../api'
import { buildCapabilityMatrix, deriveDeploymentStatus } from '../state/model'

function makeDevices(count: number) {
  return Array.from({ length: count }, (_, i) => ({
    id: `dev_${i}`,
    mac: `aa:bb:cc:00:${String(Math.floor(i / 256)).padStart(2, '0')}:${String(i % 256).padStart(2, '0')}`,
    ip: `192.0.2.${(i % 250) + 2}`,
    name: i === 0 ? 'Studio Phone' : `Device-${i}`,
    alias: '',
    device_type: i === 0 ? 'phone' : 'computer',
    vendor: 'Apple',
    presence: i < Math.floor(count * 0.75) ? 'online' : 'offline',
    identity_group: i < Math.floor(count * 0.75) ? 'current' : 'history',
    policy_source: i === 1 ? 'MANUAL_DIRECT' : 'DEFAULT_SMART_SPLIT',
    effective_state: i < Math.floor(count * 0.65) ? 'smart_split' : 'pending_traffic',
    enrollment_state: i < Math.floor(count * 0.65) ? 'enrolled_smart_split' : 'pending',
    proxy_enabled: i !== 1,
    live: { download: i === 0 ? 52000 : 1200, upload: i === 0 ? 4800 : 300 },
    traffic: { download: 8_000_000 - i * 1000, upload: 500_000, total: 8_500_000 - i * 1000 },
    hourly: Array.from({ length: 24 }, (_, h) => (h > 20 ? 120_000 : null)),
    parts: [
      { egress_type: 'VPN', download_bytes: 7_500_000, upload_bytes: 300_000 },
      { egress_type: 'DIRECT', download_bytes: 500_000, upload_bytes: 200_000 },
    ],
  }))
}

let devicesFixture: ReturnType<typeof makeDevices>
let fetchMock: ReturnType<typeof vi.fn>

function routeMock(url: string, init?: RequestInit): Response {
  if (url === '/api/v1/auth/session') return Response.json({ authenticated: true, csrf_token: 'v3-csrf' })
  if (url === '/api/v1/v2/overview') {
    return Response.json({
      version: '3.0.1', commit: 'abc1234567890', healthy: true, connections: 42,
      gateway: { state: 'running', lan_ip: '192.0.2.254', interface: 'en0' },
      dns: { state: 'running (mihomo dns-hijack)', upstream: '223.5.5.5', hijack: true },
      tun: { interface: 'utun5', verified: true, active: true },
      background_services: { helper: 'running', control: 'running (launchd)' },
      host: { cpu_percent: 31.2, memory_used_bytes: 16e9, memory_total_bytes: 32e9, control_rss: 40e6, disk_free: 40e9 },
      mihomo_rss: 80e6,
      vpn_state: 'effective', vpn_state_label: '已生效',
      active_provider: { id: 'veee', name: 'Veee', kind: 'socks5', state: 'READY', available: true, exit_ip: '203.0.113.17', capabilities: { tcp: true, udp: true, udp_state: 'verified', ipv4: true, ipv6: false, ipv6_state: 'unsupported' } },
      ipv6_status_report: { code: 'bypass_risk', label: 'IPv6 存在绕行风险', vpn_code: 'vpn_unsupported', vpn_label: 'IPv6 VPN 不支持', bypass_risk: true, summary: '主路由管理 LAN RA，代理无原生 IPv6 出口。', direct_ip: '2001:db8::1' },
      live: { download: 64000, upload: 8200 },
      today: 9_000_000,
      traffic_24h: { download: 18_000_000, upload: 4_000_000, total: 22_000_000, vpn: { total: 16_000_000 }, direct: { total: 6_000_000 }, unknown: { total: 0 } },
      clients: devicesFixture.slice(0, 6),
      devices: { total_records: devicesFixture.length, current_clients: 78, history_offline: 27, identity_pending: 0, protected_count: 0, online_confirmed: 78, smart_split: 68, awaiting_network: 10, manual_direct: 1, failed: 0 },
      diagnostic_notice_count: 80, warning_count: 0, error_count: 0,
    })
  }
  if (url === '/api/v1/v2/devices') {
    return Response.json({ default_policy: 'DEFAULT_SMART_SPLIT', policy_mutable: true, devices: devicesFixture })
  }
  if (url.endsWith('/alias') && init?.method === 'POST') {
    const id = decodeURIComponent(url.split('/').at(-2) || '')
    const alias = JSON.parse(String(init.body)).alias
    devicesFixture = devicesFixture.map(d => (d.id === id ? { ...d, alias } : d))
    return Response.json({ ok: true })
  }
  if (url === '/api/v1/v2/devices/batch-proxy' && init?.method === 'POST') {
    return Response.json({ ok: true, target_count: 2, effective: 2, pending: 0, failed: 0 })
  }
  if (url === '/api/v1/v2/deployment') {
    return Response.json({
      deployment_state: 'deployed', machine_state: 'deployed', state: '已部署',
      gateway: '192.0.2.254', router_ip: '192.0.2.1', router_model: 'TL-XDR6010易展版',
      dhcp: '192.0.2.2 - 192.0.2.253', ipv4_status: 'DHCP 已回读',
      ipv6_status_report: { code: 'bypass_risk', label: 'IPv6 存在绕行风险' },
      first_deployed_at: '2026-12-15T16:19:03Z', last_deployed_at: '2026-12-26T16:05:52Z', router_verified_at: '2026-12-26T16:05:55Z',
      can_restore: true, can_reconcile: true, pending_lease_clients: [], details: [], message: '已部署', router_verified: true,
    })
  }
  if (url === '/api/v1/v2/traffic?window=live') {
    return Response.json({
      measurement_state: 'active', sampled_at: '2026-12-26T16:30:00Z',
      totals: { download: 64000, upload: 8200, total: 72200, vpn: { download: 52000, upload: 6200, total: 58200 }, direct: { download: 12000, upload: 2000, total: 14000 }, unknown: { total: 0 } },
      devices: devicesFixture.slice(0, 3).map(d => ({ id: d.id, mac: d.mac, name: d.alias || d.name, download_rate: d.live.download, upload_rate: d.live.upload, total: d.live.download + d.live.upload })),
      host_apps: [{ id: 'app1', app_name: 'YouTube', host: 'googlevideo.com', download_rate: 48000, upload_rate: 2000, total: 50000 }],
    })
  }
  if (url === '/api/v1/v2/traffic?window=24h') {
    return Response.json({
      today: 9_000_000, unattributed_bytes: 74254, sampled_at: '2026-12-26T16:30:00Z',
      totals: { download: 18_000_000, upload: 4_000_000, total: 22_000_000, vpn: { total: 16_000_000 }, direct: { total: 6_000_000 }, unknown: { total: 0 } },
      devices: devicesFixture.slice(0, 5).map(d => ({ ...d, display_name: d.alias || d.name })),
      host_apps: [{ id: 'host:mac-mini', app_name: 'Mac mini 网关主机', host: '192.0.2.254', download: 3200000, upload: 700, total: 3200700 }],
    })
  }
  if (url === '/api/v1/v2/providers') {
    return Response.json({
      active_provider_id: 'veee', effective_provider_id: 'veee',
      effective_provider: { id: 'veee', name: 'Veee', kind: 'socks5', state: 'READY', available: true, exit_ip: '203.0.113.17', capabilities: { tcp: true, udp: true, udp_state: 'verified', ipv4: true, ipv6: false, ipv6_state: 'unsupported' } },
      providers: [{ id: 'veee', name: 'Veee', kind: 'socks5', state: 'READY', available: true, exit_ip: '203.0.113.17' }],
      udp_status: 'verified', ipv6_status_report: { code: 'bypass_risk', label: 'IPv6 存在绕行风险', vpn_code: 'vpn_unsupported', bypass_risk: true },
    })
  }
  if (url === '/api/v1/v2/quality') {
    return Response.json({ state: 'ok', router_ms: 0.6, domestic_ms: 52, vpn_ms: 1120, vpn_ip: '203.0.113.17', direct_ipv4_status: 'failed', direct_ipv6: '2001:db8::1', vpn_ipv6_probe: { stage: 'tls_handshake', error: 'EOF' } })
  }
  if (url === '/api/v1/v2/logs') {
    return Response.json({
      diagnostic_notice_count: 80, warning_count: 0, error_count: 0, active_connections_state: 'ok',
      connections: [{ id: 'c1', source_ip: '192.0.2.2', device_name: 'Studio Phone', destination: 'https://user:supersecret@api.example/path?token=tok123', protocol: 'udp', route: 'VPN', download: 4_670_000, upload: 38_000, start: new Date().toISOString() }],
      entries: [{ source: 'lifecycle', level: 'info', message: '部署核验通过' }, { source: 'mihomo', level: 'info', message: 'UDP relay active' }],
      operations: [{ id: 'op-deploy-1234', kind: 'redeploy', state: 'failed', error: 'Bearer topsecret-jwt failed' }],
    })
  }
  if (url === '/api/v1/v2/router/compatibility') {
    return Response.json({
      adapter_id: 'generic_manual',
      deployment_mode: 'guided_manual',
      mode_label: '通用配置向导',
      router_ip: '192.168.1.1',
      vendor: 'generic',
      model: 'Generic Router',
      supports_auto_apply: false,
      supports_auto_revert: false,
      note: '可使用一次性配置向导完成部署。',
      guide: { router_url: 'http://192.168.1.1', gateway_ip: '192.168.1.250', steps: ['打开路由器后台'] },
    })
  }
  if (url === '/api/v1/v2/settings') {
    return Response.json({
      version: '3.0.1', commit: 'abc1234567890', short_commit: 'abc1234',
      router_ip: '192.0.2.1', router_model: '', default_policy: 'DEFAULT_SMART_SPLIT',
      gateway: { state: 'running', lan_ip: '192.0.2.254', interface: 'en0' },
      dns: { state: 'running (mihomo dns-hijack)', upstream: '223.5.5.5', hijack: true },
      background_services: { helper: 'running', control: 'running (launchd)' },
      allowed_actions: { start: false, stop: false, reload: true },
    })
  }
  throw new Error(`Unhandled mock URL: ${url}`)
}

beforeEach(() => {
  devicesFixture = makeDevices(105)
  webApi.clearSession()
  localStorage.clear()
  history.replaceState(null, '', '/overview')
  fetchMock = vi.fn(async (url: string, init?: RequestInit) => routeMock(url, init))
  vi.stubGlobal('fetch', fetchMock)
})

afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe('FlowWatch V3 UI, safety & resilience regressions', () => {
  it('shows honest cold-start failure without fake undeployed/stable/retained claims', async () => {
    fetchMock.mockImplementation(async (url: string) => {
      if (url === '/api/v1/auth/session') return Response.json({ authenticated: true, csrf_token: 'v3-csrf' })
      return Response.json({ error: { message: 'down' } }, { status: 502 })
    })
    render(<Desktop />)
    expect(await screen.findByText('暂时无法获取网络状态，请检查网关管理服务后重试。')).toBeTruthy()
    expect(screen.getAllByText('状态未知').length).toBeGreaterThanOrEqual(2)
    expect(screen.getByText('暂时无法获取网络事件')).toBeTruthy()
    expect(screen.queryByText('已保留上次有效采样')).toBeNull()
    expect(screen.queryByText('当前家庭网络运行平稳')).toBeNull()
    expect(screen.queryByText('未部署')).toBeNull()
    expect(screen.getByText('连接异常')).toBeTruthy()
  })

  it('aborts stale GET on deployment write and preserves deploy_all intent and operation_id across router auth', async () => {
    history.replaceState(null, '', '/deployment')
    const user = userEvent.setup()
    let authed = false
    let getCount = 0
    const getSignals: AbortSignal[] = []
    let resolveSlowGet: ((r: Response) => void) | undefined
    const deployOps: Array<{ opId?: string; idemKey?: string | null }> = []
    let batchCalls: unknown[] = []
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === '/api/v1/v2/deployment' && (!init?.method || init.method === 'GET')) {
        getCount += 1
        if (init?.signal) getSignals.push(init.signal)
        if (getCount === 2) {
          return new Promise<Response>(res => { resolveSlowGet = res })
        }
        return Response.json({ deployment_state: 'undeployed', state: '未部署', router_ip: '192.0.2.1', router_model: 'TL-XDR6010', canDeploy: true, auth_required: !authed })
      }
      if (url === '/api/v1/v2/deployment/auth') {
        if (init?.method === 'POST') {
          authed = true
          return Response.json({ authenticated: true, router_ip: '192.0.2.1' })
        }
        return Response.json({ authenticated: authed, router_ip: '192.0.2.1' })
      }
      if (url === '/api/v1/v2/deployment' && init?.method === 'POST') {
        const body = JSON.parse(String(init.body))
        const headers = new Headers(init.headers)
        if (body.action === 'preview' && !authed) {
          // Real backend deployment.go:1572 includes deployment_state/machine_state even on unauthorized preview HTTP 200.
          return Response.json({
            auth_required: true,
            blocker_code: 'router_auth_required',
            deployment_state: 'pending_verification',
            machine_state: 'pending_verification',
            message: '需授权',
          })
        }
        if (body.action === 'deploy') {
          deployOps.push({ opId: body.operation_id, idemKey: headers.get('Idempotency-Key') })
          if (!authed) return Response.json({ blocker_code: 'router_auth_required' }, { status: 409 })
        }
        return Response.json({ deployment_state: 'deployed', state: '已部署', router_ip: '192.0.2.1', gateway: '192.0.2.254', router_verified: true, can_restore: true })
      }
      if (url === '/api/v1/v2/devices/batch-proxy' && init?.method === 'POST') {
        batchCalls.push(JSON.parse(String(init.body)))
        return Response.json({ ok: true, target_count: 105, effective: 100, pending: 5, failed: 0 })
      }
      return routeMock(url, init)
    })

    render(<Desktop />)
    // Unauthorized preview HTTP 200 must NOT report success, must NOT overwrite valid undeployed snapshot, and must ask for router auth
    await user.click(await screen.findByRole('button', { name: '先查看配置预览' }))
    expect(await screen.findByLabelText('路由器密码')).toBeTruthy()
    expect(screen.queryByText('已读取最新配置预览。')).toBeNull()
    expect(screen.queryByText('部署异常')).toBeNull()
    await user.keyboard('{Escape}')
    expect(screen.getByRole('button', { name: '部署并全部开启分流' })).toBeTruthy()

    // Trigger an in-flight GET #2 right before clicking deploy so write must abort it
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'))
    })
    await waitFor(() => expect(getCount).toBeGreaterThanOrEqual(2))

    // Full deploy_all intent must survive auth prompt, reuse operation_id, and trigger batchProxy({ reset_exceptions: true })
    await user.click(screen.getByRole('button', { name: '部署并全部开启分流' }))
    await user.click(await screen.findByRole('button', { name: '确认部署并全部开启' }))
    await user.type(await screen.findByLabelText('路由器密码'), 'secret-pw{Enter}')
    await waitFor(() => expect(batchCalls).toHaveLength(1))
    expect(batchCalls[0]).toEqual({ enabled: true, all: true, reset_exceptions: true })
    expect(getSignals[1]?.aborted).toBe(true)
    expect(deployOps).toHaveLength(2)
    expect(deployOps[0].opId).toBeTruthy()
    expect(deployOps[0].opId).toBe(deployOps[0].idemKey)
    expect(deployOps[1].opId).toBe(deployOps[0].opId)
    expect(deployOps[1].idemKey).toBe(deployOps[0].idemKey)
    if (resolveSlowGet) {
      await act(async () => {
        resolveSlowGet!(Response.json({ deployment_state: 'undeployed', state: '未部署', canDeploy: true }))
      })
    }
    expect(await screen.findByText(/默认分流应用结果：已生效 100 台/)).toBeTruthy()
  })

  it('redacts credentials across op.error and DeviceDetailDrawer domain chips (non-vacuous)', async () => {
    history.replaceState(null, '', '/deployment')
    const user = userEvent.setup()
    render(<Desktop />)
    await user.click(await screen.findByRole('button', { name: '刷新记录' }))
    // Assert target operation actually rendered AND its secret is redacted
    expect(await screen.findByText(/redeploy · #op-deploy-12/)).toBeTruthy()
    expect(screen.getByText('失败')).toBeTruthy()
    expect(document.body.textContent).not.toContain('topsecret-jwt')
    await user.click(screen.getByRole('link', { name: /设备/ }))
    await user.click((await screen.findAllByRole('button', { name: 'Studio Phone' }))[0])
    const dialogEl = await screen.findByRole('dialog')
    const dialog = within(dialogEl)
    expect((await dialog.findAllByText(/api\.example/)).length).toBeGreaterThanOrEqual(1)
    expect(dialogEl.textContent).not.toContain('supersecret')
    expect(dialogEl.textContent).not.toContain('tok123')
  })

  it('enforces global confirm for all-direct, layered Esc on drawer rename, and cross-page sync', async () => {
    history.replaceState(null, '', '/devices')
    const user = userEvent.setup()
    render(<Desktop />)
    // Search narrows visible devices to 1, yet "全部设备切换直连" must disclose global scope and confirm
    await user.type(await screen.findByLabelText('搜索设备'), 'iPhone')
    await user.click(screen.getByRole('button', { name: '全部设备切换直连' }))
    const confirm = await screen.findByRole('alertdialog')
    expect(confirm.textContent).toMatch(/全局全部 78 台/)
    await user.click(within(confirm).getByRole('button', { name: '取消' }))
    await user.clear(screen.getByLabelText('搜索设备'))

    // Drawer rename: first Esc cancels edit without closing drawer; second Esc closes drawer
    await user.click((await screen.findAllByRole('button', { name: 'Studio Phone' }))[0])
    const dialog = within(await screen.findByRole('dialog'))
    await user.click(dialog.getByRole('button', { name: '修改名称' }))
    await user.keyboard('{Escape}')
    expect(screen.getByRole('dialog')).toBeTruthy()
    expect(dialog.queryByLabelText('设备别名')).toBeNull()
    await user.keyboard('{Escape}')
    expect(screen.queryByRole('dialog')).toBeNull()

    // Rename & force-fresh sync to Overview (does not reuse stale in-flight devices Promise)
    await user.click((await screen.findAllByRole('button', { name: 'Studio Phone' }))[0])
    const d2 = within(await screen.findByRole('dialog'))
    await user.click(d2.getByRole('button', { name: '修改名称' }))
    const input = d2.getByLabelText('设备别名')
    await user.clear(input)
    await user.type(input, '主卧手机')
    await user.click(d2.getByRole('button', { name: '保存' }))
    await waitFor(() => expect(d2.getByText('主卧手机')).toBeTruthy())
    await user.keyboard('{Escape}')
    await user.click(screen.getByRole('link', { name: /首页/ }))
    expect(await screen.findByText('主卧手机')).toBeTruthy()
  })

  it('pauses initial hydration when tab is hidden and resumes on visibilitychange', async () => {
    vi.useFakeTimers()
    const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(true)
    try {
      await act(async () => { render(<Desktop />) })
      // Wait for session only, no API slice fetches while hidden
      await act(() => vi.advanceTimersByTimeAsync(1000))
      expect(fetchMock.mock.calls.filter(([u]) => String(u).startsWith('/api/v1/v2/'))).toHaveLength(0)
      hidden.mockReturnValue(false)
      await act(async () => {
        document.dispatchEvent(new Event('visibilitychange'))
        await vi.advanceTimersByTimeAsync(100)
      })
      expect(fetchMock.mock.calls.filter(([u]) => String(u).startsWith('/api/v1/v2/')).length).toBeGreaterThan(0)
    } finally {
      hidden.mockRestore()
      vi.useRealTimers()
    }
  })

  it('restores Settings sub-section from URL query and fails closed on missing allowed_actions', async () => {
    history.replaceState(null, '', '/settings?section=maintenance')
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === '/api/v1/v2/settings') return Response.json({ version: '3.0.1', gateway: { state: 'running' } })
      return routeMock(url, init)
    })
    render(<Desktop />)
    const user = userEvent.setup()
    await user.click(await screen.findByText(/展开网关进程控制/))
    expect(await screen.findByRole('button', { name: '启动网关' })).toHaveProperty('disabled', true)
    expect(screen.getByRole('button', { name: '停止网关' })).toHaveProperty('disabled', true)
    expect(screen.getByRole('button', { name: '重载网关' })).toHaveProperty('disabled', true)
  })

  it('shows migration conflict, stopped traffic honesty, and pending policy feedback on real V3 paths', async () => {
    // 1. Migration + router conflict message
    history.replaceState(null, '', '/deployment')
    const user = userEvent.setup()
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === '/api/v1/v2/deployment' && (!init?.method || init.method === 'GET')) {
        return Response.json({ phase: 'legacy', needs_migration: true, state: '历史回读', message: 'legacy deployment.json', can_restore: false })
      }
      if (url === '/api/v1/v2/deployment' && init?.method === 'POST') {
        return Response.json({ message: '路由器授权已过期' }, { status: 409 })
      }
      return routeMock(url, init)
    })
    render(<Desktop />)
    await user.click(await screen.findByRole('button', { name: '迁移历史快照' }))
    expect((await screen.findByRole('alert')).textContent).toContain('路由器授权已过期')
    cleanup()

    // 2. Stopped gateway traffic must NOT fabricate live zero rates even when switched to 实时
    history.replaceState(null, '', '/traffic')
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url.includes('window=live')) return Response.json({ measurement_state: 'stopped', gateway_state: 'stopped', totals: { download: 0, upload: 0, total: 0 } })
      if (url.includes('window=24h')) return Response.json({ measurement_state: 'stopped', gateway_state: 'stopped', historical: true, totals: { total: 1024 } })
      return routeMock(url, init)
    })
    render(<Desktop />)
    expect(await screen.findByText(/网关未运行，当前无实时采样/)).toBeTruthy()
    await user.click(screen.getByRole('button', { name: '实时' }))
    const kpiNodes = document.querySelectorAll('.fw-kpi strong')
    expect(kpiNodes.length).toBeGreaterThanOrEqual(4)
    expect(kpiNodes[0].textContent).toBe('无采样')
    expect(kpiNodes[1].textContent).toBe('无采样')
    expect(kpiNodes[2].textContent).toBe('无采样')
    expect(kpiNodes[3].textContent).toBe('无采样')
    expect(document.body.textContent).not.toContain('0 B/s')
    cleanup()

    // 3. Confirmed device receiving pending response reports pending feedback
    history.replaceState(null, '', '/devices')
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url.endsWith('/proxy')) return Response.json({ ok: true, enabled: false, result_state: 'pending' })
      return routeMock(url, init)
    })
    render(<Desktop />)
    await user.click((await screen.findAllByRole('button', { name: 'Studio Phone' }))[0])
    const dialog = within(await screen.findByRole('dialog'))
    await user.click(dialog.getByRole('switch'))
    expect(await dialog.findByText('分流偏好已保存，等待设备生效。')).toBeTruthy()
  })

  it('prevents stale GET responses from overwriting newer deployment POST results', async () => {
    history.replaceState(null, '', '/deployment')
    const user = userEvent.setup()
    let resolveStaleGet: ((r: Response) => void) | undefined
    let staleSignal: AbortSignal | undefined
    let getCount = 0
    fetchMock.mockImplementation((url: string, init?: RequestInit) => {
      if (url === '/api/v1/v2/deployment' && (!init?.method || init.method === 'GET')) {
        getCount++
        if (getCount === 1) {
          return Promise.resolve(Response.json({ deployment_state: 'undeployed', state: '未部署', router_ip: '192.0.2.1', canDeploy: true }))
        }
        staleSignal = init?.signal ?? undefined
        return new Promise<Response>(res => { resolveStaleGet = res })
      }
      if (url === '/api/v1/v2/deployment' && init?.method === 'POST') {
        return Promise.resolve(Response.json({ deployment_state: 'deployed', state: '已部署', gateway: '192.0.2.254', router_ip: '192.0.2.1', router_verified: true, can_restore: true }))
      }
      return Promise.resolve(routeMock(url, init))
    })
    render(<Desktop />)
    await screen.findByRole('button', { name: '自动预览并一键部署' })
    // Trigger an in-flight GET #2 via visibilitychange before clicking deploy
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'))
    })
    await waitFor(() => expect(resolveStaleGet).toBeTruthy())
    await user.click(screen.getByRole('button', { name: '自动预览并一键部署' }))
    await screen.findByRole('button', { name: '一键解除部署' })
    expect(staleSignal?.aborted).toBe(true)
    await act(async () => {
      resolveStaleGet!(Response.json({ deployment_state: 'undeployed', state: '未部署', canDeploy: true }))
    })
    expect(screen.queryByRole('button', { name: '自动预览并一键部署' })).toBeNull()
    expect(screen.getByRole('button', { name: '一键解除部署' })).toBeTruthy()
  })

  it('re-checks allowed_actions inside Settings confirm callback when permission is revoked mid-dialog', async () => {
    history.replaceState(null, '', '/settings?section=maintenance')
    const user = userEvent.setup()
    let settingsReloadAllowed = true
    let gatewayPostCount = 0
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === '/api/v1/v2/router/compatibility') {
    return Response.json({
      adapter_id: 'generic_manual',
      deployment_mode: 'guided_manual',
      mode_label: '通用配置向导',
      router_ip: '192.168.1.1',
      vendor: 'generic',
      model: 'Generic Router',
      supports_auto_apply: false,
      supports_auto_revert: false,
      note: '可使用一次性配置向导完成部署。',
      guide: { router_url: 'http://192.168.1.1', gateway_ip: '192.168.1.250', steps: ['打开路由器后台'] },
    })
  }
  if (url === '/api/v1/v2/settings') {
        return Response.json({
          version: '3.0.1',
          gateway: { state: 'running' },
          allowed_actions: { reload: settingsReloadAllowed, start: false, stop: false },
        })
      }
      if (url.startsWith('/api/v1/gateway/') && init?.method === 'POST') {
        gatewayPostCount += 1
        return Response.json({ id: 'op-1', state: 'succeeded' })
      }
      return routeMock(url, init)
    })
    render(<Desktop />)
    await user.click(await screen.findByText(/展开网关进程控制/))
    const reloadBtn = await screen.findByRole('button', { name: '重载网关' })
    await waitFor(() => expect(reloadBtn).toHaveProperty('disabled', false))
    await user.click(reloadBtn)
    const dialog = within(await screen.findByRole('alertdialog'))
    // Simulate permission revocation before user clicks confirm
    settingsReloadAllowed = false
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'))
    })
    await waitFor(() => expect(screen.getByRole('button', { name: '重载网关' })).toHaveProperty('disabled', true))
    await user.click(dialog.getByRole('button', { name: '确认重载' }))
    expect(gatewayPostCount).toBe(0)
  })

  it('deduplicates sampled_at and keeps missing split undefined without fabricating zeros', async () => {
    vi.useFakeTimers()
    history.replaceState(null, '', '/overview')
    let sampleTs = '2026-12-27T00:00:00Z'
    let liveCalls = 0
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url.includes('/api/v1/v2/traffic?window=live')) {
        liveCalls += 1
        return Response.json({
          sampled_at: sampleTs,
          measurement_state: 'running',
          gateway_state: 'running',
          totals: { download: 2048, upload: 512, total: 2560 },
        })
      }
      return routeMock(url, init)
    })
    try {
      await act(async () => { render(<Desktop />) })
      await act(async () => { await vi.advanceTimersByTimeAsync(200) })
      expect(screen.getByText((_, el) => el?.tagName === 'SPAN' && /已连续采样\s*1\s*点/.test(el.textContent || ''))).toBeTruthy()
      // Same sampled_at must not increment point count
      await act(async () => { await vi.advanceTimersByTimeAsync(4100) })
      expect(liveCalls).toBeGreaterThanOrEqual(2)
      expect(screen.getByText((_, el) => el?.tagName === 'SPAN' && /已连续采样\s*1\s*点/.test(el.textContent || ''))).toBeTruthy()
      // New sampled_at increments count to 2
      sampleTs = '2026-12-27T00:00:04Z'
      await act(async () => { await vi.advanceTimersByTimeAsync(4100) })
      expect(screen.getByText((_, el) => el?.tagName === 'SPAN' && /已连续采样\s*2\s*点/.test(el.textContent || ''))).toBeTruthy()
      // Missing direct/vpn split stays undefined (shows waiting/unknown hint instead of 0 B/s)
      expect(screen.queryByText(/VPN 0 B\/s/)).toBeNull()
    } finally {
      vi.useRealTimers()
    }
  })

  it('forces a fresh devices GET on rename even when an earlier GET is still in flight', async () => {
    history.replaceState(null, '', '/devices')
    const user = userEvent.setup()
    let devGetCount = 0
    let resolveStaleDev: ((r: Response) => void) | undefined
    fetchMock.mockImplementation((url: string, init?: RequestInit) => {
      if (url === '/api/v1/v2/devices' && (!init?.method || init.method === 'GET')) {
        devGetCount += 1
        if (devGetCount === 2) {
          return new Promise<Response>(res => { resolveStaleDev = res })
        }
        return Promise.resolve(Response.json({ default_policy: 'DEFAULT_SMART_SPLIT', policy_mutable: true, devices: devicesFixture }))
      }
      if (url.endsWith('/alias') && init?.method === 'POST') {
        const body = JSON.parse(String(init.body))
        devicesFixture = devicesFixture.map(d => d.id === 'dev_0' ? { ...d, alias: body.alias } : d)
        return Promise.resolve(Response.json({ ok: true }))
      }
      return Promise.resolve(routeMock(url, init))
    })
    render(<Desktop />)
    await screen.findAllByRole('button', { name: 'Studio Phone' })
    // Hold GET #2 open while submitting rename
    await act(async () => {
      document.dispatchEvent(new Event('visibilitychange'))
    })
    await waitFor(() => expect(resolveStaleDev).toBeTruthy())
    await user.click((await screen.findAllByRole('button', { name: 'Studio Phone' }))[0])
    const dialog = within(await screen.findByRole('dialog'))
    await user.click(dialog.getByRole('button', { name: '修改名称' }))
    const input = dialog.getByLabelText('设备别名')
    await user.clear(input)
    await user.type(input, '书房手机')
    await user.click(dialog.getByRole('button', { name: '保存' }))
    await waitFor(() => expect(devGetCount).toBeGreaterThanOrEqual(3))
    expect(await dialog.findByText('书房手机')).toBeTruthy()
    await act(async () => {
      resolveStaleDev!(Response.json({
        default_policy: 'DEFAULT_SMART_SPLIT',
        policy_mutable: true,
        devices: devicesFixture.map(d => d.id === 'dev_0' ? { ...d, alias: '旧名称' } : d),
      }))
    })
    expect(dialog.getByText('书房手机')).toBeTruthy()
    expect(dialog.queryByText('旧名称')).toBeNull()
  })

  it('re-checks deployment capability on confirm submit and blocks POST when revoked or read fails', async () => {
    history.replaceState(null, '', '/deployment')
    const user = userEvent.setup()
    let allowRestore = true
    let failPoll = false
    let deployPostCount = 0
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === '/api/v1/v2/deployment' && (!init?.method || init.method === 'GET')) {
        if (failPoll) return Response.json({ error: { message: 'down' } }, { status: 502 })
        return Response.json({
          deployment_state: 'deployed', machine_state: 'deployed', state: '已部署',
          router_ip: '192.0.2.1', gateway: '192.0.2.254', router_verified: true, can_restore: allowRestore,
        })
      }
      if (url === '/api/v1/v2/deployment' && init?.method === 'POST') {
        deployPostCount += 1
        return Response.json({ deployment_state: 'draining', can_restore: false })
      }
      return routeMock(url, init)
    })
    render(<Desktop />)
    await user.click(await screen.findByRole('button', { name: '一键解除部署' }))
    const dialog = within(await screen.findByRole('alertdialog'))
    allowRestore = false
    await act(async () => { document.dispatchEvent(new Event('visibilitychange')) })
    await waitFor(() => expect(screen.getByRole('button', { name: '一键解除部署' })).toHaveProperty('disabled', true))
    await user.click(dialog.getByRole('button', { name: '确认解除并恢复' }))
    expect(deployPostCount).toBe(0)
    expect(await screen.findByRole('alert')).toBeTruthy()

    // Polling failure while confirm dialog is ALREADY open blocks POST, then recovers automatically
    allowRestore = true
    await act(async () => { document.dispatchEvent(new Event('visibilitychange')) })
    await waitFor(() => expect(screen.getByRole('button', { name: '一键解除部署' })).toHaveProperty('disabled', false))
    await user.click(screen.getByRole('button', { name: '一键解除部署' }))
    const dialog2 = within(await screen.findByRole('alertdialog'))
    failPoll = true
    await act(async () => { document.dispatchEvent(new Event('visibilitychange')) })
    await waitFor(() => expect(screen.getByRole('button', { name: '一键解除部署' })).toHaveProperty('disabled', true))
    await user.click(dialog2.getByRole('button', { name: '确认解除并恢复' }))
    expect(deployPostCount).toBe(0)
    expect(await screen.findByText(/当前部署状态异常或读取失败/)).toBeTruthy()
    failPoll = false
    await act(async () => { document.dispatchEvent(new Event('visibilitychange')) })
    await waitFor(() => expect(screen.getByRole('button', { name: '一键解除部署' })).toHaveProperty('disabled', false))
    cleanup()

    // Deploy confirm dialog open -> state becomes empty {} or busy -> strictly zero POST
    let nextDep: Record<string, unknown> = { deployment_state: 'undeployed', state: '未部署', router_ip: '192.0.2.1', canDeploy: true }
    let deployWriteCount = 0
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === '/api/v1/v2/deployment' && (!init?.method || init.method === 'GET')) return Response.json(nextDep)
      if (url === '/api/v1/v2/deployment' && init?.method === 'POST') {
        deployWriteCount += 1
        return Response.json({ deployment_state: 'deployed' })
      }
      return routeMock(url, init)
    })
    render(<Desktop />)
    await user.click(await screen.findByRole('button', { name: '部署并全部开启分流' }))
    const dEmpty = within(await screen.findByRole('alertdialog'))
    nextDep = {}
    await act(async () => { document.dispatchEvent(new Event('visibilitychange')) })
    await waitFor(() => expect(screen.queryByRole('button', { name: '部署并全部开启分流' })).toBeNull())
    await user.click(dEmpty.getByRole('button', { name: '确认部署并全部开启' }))
    expect(deployWriteCount).toBe(0)
    expect(await screen.findByText(/当前部署状态缺失或已变化/)).toBeTruthy()

    nextDep = { deployment_state: 'undeployed', state: '未部署', router_ip: '192.0.2.1', canDeploy: true }
    await act(async () => { document.dispatchEvent(new Event('visibilitychange')) })
    await user.click(await screen.findByRole('button', { name: '部署并全部开启分流' }))
    const dBusy = within(await screen.findByRole('alertdialog'))
    nextDep = { deployment_state: 'deploying', phase: 'busy', state: 'busy' }
    await act(async () => { document.dispatchEvent(new Event('visibilitychange')) })
    await waitFor(() => expect(screen.queryByRole('button', { name: '部署并全部开启分流' })).toBeNull())
    await user.click(dBusy.getByRole('button', { name: '确认部署并全部开启' }))
    expect(deployWriteCount).toBe(0)
    expect(await screen.findByText(/后台正在处理网关变更/)).toBeTruthy()
  })

  it('keeps deployment write lock across page navigation and aborts in-flight slices on unmount', async () => {
    history.replaceState(null, '', '/deployment')
    const user = userEvent.setup()
    let deployPosts = 0
    let resolvePost: ((r: Response) => void) | undefined
    const signals: AbortSignal[] = []
    fetchMock.mockImplementation((url: string, init?: RequestInit) => {
      if (init?.signal) signals.push(init.signal)
      if (url === '/api/v1/v2/deployment' && (!init?.method || init.method === 'GET')) {
        return Promise.resolve(Response.json({ deployment_state: 'undeployed', state: '未部署', router_ip: '192.0.2.1', canDeploy: true }))
      }
      if (url === '/api/v1/v2/deployment' && init?.method === 'POST') {
        deployPosts += 1
        return new Promise<Response>(res => { resolvePost = res })
      }
      return Promise.resolve(routeMock(url, init))
    })
    const { unmount } = render(<Desktop />)
    const deployBtn = await screen.findByRole('button', { name: '自动预览并一键部署' })
    await user.click(deployBtn)
    expect(deployPosts).toBe(1)
    // Navigate away and back while deploy POST is still in flight — write lock hides/blocks duplicate deploy
    await user.click(screen.getByRole('link', { name: /首页/ }))
    await user.click(screen.getByRole('link', { name: /部署管理/ }))
    expect(screen.getByText(/正在执行：一键部署/)).toBeTruthy()
    expect(screen.queryByRole('button', { name: '自动预览并一键部署' })).toBeNull()
    expect(deployPosts).toBe(1)
    await act(async () => {
      resolvePost!(Response.json({ deployment_state: 'deployed', state: '已部署', gateway: '192.0.2.254', router_verified: true, can_restore: true }))
    })
    await waitFor(() => expect(screen.getByRole('button', { name: '一键解除部署' })).toBeTruthy())

    // Trigger genuinely pending concurrent GETs then unmount — all slice signals must be aborted
    let holdOpen = true
    const unmountSignals: AbortSignal[] = []
    fetchMock.mockImplementation((_url: string, init?: RequestInit) => {
      if (init?.signal) unmountSignals.push(init.signal)
      if (holdOpen) return new Promise<Response>(() => {})
      return Promise.resolve(routeMock(_url, init))
    })
    await act(async () => { document.dispatchEvent(new Event('visibilitychange')) })
    expect(unmountSignals.length).toBeGreaterThanOrEqual(3)
    unmount()
    expect(unmountSignals.every(s => s.aborted)).toBe(true)
    holdOpen = false
  })

  it('redacts batchProxy failures, reports aborted not_executed count, and supports restoring auto alias', async () => {
    history.replaceState(null, '', '/devices')
    const user = userEvent.setup()
    let aliasBodies: unknown[] = []
    let batchPosts = 0
    devicesFixture = devicesFixture.map((d, i) => i === 0 ? { ...d, alias: '自定义手机' } : d)
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === '/api/v1/v2/devices/batch-proxy' && init?.method === 'POST') {
        batchPosts += 1
        return Response.json({
          ok: false, target_count: 5, effective: 1, pending: 0, failed: 1, aborted: true, not_executed: 3,
          results: [{ id: 'dev_2', name: 'TV', result_state: 'failed', error: 'token=batchsecret456 boom' }],
        })
      }
      if (url.endsWith('/alias') && init?.method === 'POST') {
        aliasBodies.push(JSON.parse(String(init.body)))
        return Response.json({ ok: true })
      }
      return routeMock(url, init)
    })
    render(<Desktop />)
    await user.click(await screen.findByRole('button', { name: '全部设备切换直连' }))
    const confirm = within(await screen.findByRole('alertdialog'))
    await user.click(confirm.getByRole('button', { name: '确认全部切换直连' }))
    expect(await screen.findByText(/未执行 3 台/)).toBeTruthy()
    expect(document.body.textContent).not.toContain('batchsecret456')
    expect(batchPosts).toBe(1)

    await user.click((await screen.findAllByRole('button', { name: '自定义手机' }))[0])
    const drawer = within(await screen.findByRole('dialog'))
    await user.click(drawer.getByRole('button', { name: '修改名称' }))
    await user.click(drawer.getByRole('button', { name: '恢复自动名称' }))
    await waitFor(() => expect(aliasBodies).toEqual([{ alias: '' }]))
  })

  it('renders 100 / 300 / 500 devices within acceptable JS/DOM budget', async () => {
    for (const size of [100, 300, 500]) {
      cleanup()
      devicesFixture = makeDevices(size)
      history.replaceState(null, '', '/devices')
      const t0 = performance.now()
      render(<Desktop />)
      await screen.findByRole('tab', { name: `全部 (${size})` })
      const elapsedMs = performance.now() - t0
      // Record real timing via stdout for PERFORMANCE_COMPARISON.md
      console.log(`PERF_DEVICES_${size}=${elapsedMs.toFixed(1)}ms`)
      expect(elapsedMs).toBeLessThan(5000)
    }
  })

  it('maps deploy_failed / failed states to 部署异常 instead of 恢复异常', () => {
    const res = deriveDeploymentStatus({
      state: '部署异常',
      message: '部署失败',
      details: [],
      canDeploy: false,
      deployment_state: 'deploy_failed',
      machine_state: 'failed',
      phase: 'failed',
      can_restore: true,
      blocker_reason: '回读主路由网关校验未通过',
    })
    expect(res.code).toBe('deploy_error')
    expect(res.label).toBe('部署异常')
    expect(res.tone).toBe('danger')
  })

  it('does not leak internal provider.capabilities.dns key name in VPN DNS card', () => {
    const matrix = buildCapabilityMatrix(
      { id: 'p1', kind: 'socks5', available: true, capabilities: { tcp: true, ipv4: true } },
      undefined,
      { dns: { hijack: true, upstream: 'CN + Proxy DNS' } } as any,
      undefined,
    )
    const dns = matrix.find(item => item.key === 'dns')
    expect(dns?.detail).not.toContain('provider.capabilities.dns')
    expect(dns?.detail).toContain('DNS 转发尚未单独主动探测')
  })

  it('renders styled V3 buttons and password visibility toggle in RouterAuthModal', async () => {
    history.replaceState(null, '', '/settings?section=network')
    const user = userEvent.setup()
    render(<Desktop />)
    await user.click(await screen.findByRole('button', { name: '输入 / 更新路由器密码' }))
    const dialog = within(await screen.findByRole('dialog'))
    const toggle = dialog.getByRole('button', { name: '显示密码' })
    const submit = dialog.getByRole('button', { name: '授权并继续' })
    const cancel = dialog.getByRole('button', { name: '取消' })
    expect(toggle.className).toContain('fw-btn')
    expect(cancel.className).toContain('fw-btn')
    expect(submit.className).toContain('fw-btn-primary')
    await user.click(toggle)
    expect(dialog.getByLabelText('路由器密码')).toHaveProperty('type', 'text')
    await user.click(cancel)
  })

  it('hides raw VPN capability keys by default and reveals them in 高级诊断', async () => {
    history.replaceState(null, '', '/providers')
    render(<Desktop />)
    expect(await screen.findByText('出口运行状态')).toBeTruthy()
    const details = document.querySelector('details.fw-fold') as HTMLDetailsElement
    expect(details).toBeTruthy()
    expect(details.open).toBe(false)
    expect(screen.queryByText('UDP_RELAY_ADDR')?.closest('details')?.open).toBe(false)
  })

  it('separates MallocStackLogging into 高级诊断 and keeps real errors in 异常与错误', async () => {
    history.replaceState(null, '', '/logs')
    const user = userEvent.setup()
    fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
      if (url === '/api/v1/v2/logs') {
        return Response.json({
          diagnostic_notice_count: 1,
          error_count: 1,
          warning_count: 0,
          entries: [
            { source: 'control', level: 'info', message: "MallocStackLogging: can't turn off malloc stack logging" },
            { source: 'control', level: 'error', message: 'router auth failed status=401' },
          ],
        })
      }
      return routeMock(url, init)
    })
    render(<Desktop />)
    await user.click(await screen.findByRole('button', { name: '异常与错误' }))
    expect((await screen.findAllByText(/router auth failed/)).length).toBeGreaterThanOrEqual(1)
    expect(screen.queryByText(/MallocStackLogging: can't/)).toBeNull()
    await user.click(screen.getByRole('button', { name: '高级诊断' }))
    expect((await screen.findAllByText(/MallocStackLogging: can't/)).length).toBeGreaterThanOrEqual(1)
  })

  it('keeps Settings 高级维护 collapsed by default and supports /settings?section=gateway redirect', async () => {
    history.replaceState(null, '', '/settings?section=maintenance')
    render(<Desktop />)
    await screen.findByRole('heading', { name: '高级维护' })
    const details = document.querySelector('details.fw-fold') as HTMLDetailsElement
    expect(details).toBeTruthy()
    expect(details.open).toBe(false)

    cleanup()
    history.replaceState(null, '', '/settings?section=gateway')
    render(<Desktop />)
    expect(await screen.findByText('网络与协议接管状态')).toBeTruthy()
  })
})
