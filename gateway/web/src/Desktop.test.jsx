// @vitest-environment jsdom
import { DeploymentPanel } from './components/DeploymentPanel'
import { act, cleanup, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { Desktop } from './Desktop'
import { webApi } from './api'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

const css = readFileSync(resolve('src/desktop.css'), 'utf8')

const provider = { id: 'office', name: 'Office VPN', kind: 'socks5', state: 'active', exit_ip: '203.0.113.10', endpoint: { host: '127.0.0.1', port: 1080 }, capabilities: { tcp: true, udp: true, udp_state: 'verified', ipv4: true, ipv6: false, ipv6_state: 'unsupported' } }
const totals = { direct: { download: 1024, upload: 512, total: 1536 }, vpn: { total: 4096 }, unknown: { total: 0 } }
const gateway = { state: 'running', lan_ip: '192.168.1.20', interface: 'en0' }
const dns = { state: 'running', upstream: '223.5.5.5', hijack: true }
let deployed
let signedIn
let proxyEnabled

function fixture(path, init) {
  switch (path) {
    case '/api/v1/v2/deployment': {
      const action = init?.body && JSON.parse(init.body).action
      if (action === 'deploy') deployed = true
      if (action === 'restore') deployed = false
      return Response.json({
        phase: deployed ? 'deployed' : 'idle',
        deployment_state: deployed ? 'deployed' : 'undeployed',
        state: deployed ? '已部署' : (action || 'ready'),
        message: action ? '返回 ' + action : '等待部署',
        details: ['仅限已授权设备'],
        router_ip: '192.168.1.1',
        router_model: 'TL-XDR6010易展版',
        canDeploy: !deployed,
        canRestore: deployed,
        can_restore: deployed,
        token: action === 'preview' ? 'mock-preview' : undefined,
      })
    }
    case '/api/v1/auth/session': return Response.json({ authenticated: signedIn, csrf_token: signedIn ? 'mock-session-csrf' : undefined })
    case '/api/v1/auth/login': {
      signedIn = JSON.parse(String(init?.body)).passcode === 'mock-login-code'
      return Response.json(signedIn ? { authenticated: true, csrf_token: 'mock-login-csrf' } : {}, { status: signedIn ? 200 : 401 })
    }
    case '/api/v1/auth/logout': signedIn = false; return Response.json({ ok: true })
    case '/api/v1/v2/overview': return Response.json({
      version: '3.0.1', commit: '0123456', healthy: true, connections: 7,
      gateway, dns, active_provider: provider, tun: { interface: 'utun9', verified: true, active: true },
      background_services: { helper: 'running', control: 'running' },
      host: { cpu_percent: 21.4, memory_used_bytes: 1024, control_rss: 4096 },
      live: { download: 18000, upload: 2000 }, traffic_24h: totals,
      devices: { enrolled: 1, discovered: 2, current_clients: 2, online_confirmed: 1, smart_split: proxyEnabled ? 1 : 0, awaiting_network: 0, protected_count: 0, total_records: 3 },
      warnings: ['DNS warning'],
    })
    case '/api/v1/v2/devices': return Response.json({
      gateway_lan_ip: gateway.lan_ip,
      default_policy: 'DEFAULT_SMART_SPLIT',
      policy_mutable: true,
      devices: [
        { id: 'macbook/work', presence: 'online', alias: 'MacBook', ip: '192.168.1.23', mac: 'aa:bb:cc:dd:ee:ff', enrollment_method: 'manual_default_gateway', enrollment_state: proxyEnabled ? 'enrolled_smart_split' : 'enrolled_direct_only', effective_state: proxyEnabled ? 'smart_split' : 'direct', policy_source: proxyEnabled ? 'DEFAULT_SMART_SPLIT' : 'MANUAL_DIRECT', proxy_enabled: proxyEnabled, traffic: { total: 1024 } },
        { id: 'neighbor', name: 'ARP neighbor', ip: '192.168.1.24', enrollment_state: 'not_enrolled', effective_state: 'unmanaged' },
        { name: 'Unconfirmed host', ip: '192.168.1.25' },
      ],
    })
    case '/api/v1/v2/devices/one/proxy':
    case '/api/v1/v2/devices/macbook%2Fwork/proxy': proxyEnabled = JSON.parse(String(init?.body)).enabled; return Response.json({ ok: true, enabled: proxyEnabled, result_state: 'effective' })
    case '/api/v1/v2/traffic?window=live': return Response.json({ measurement_state: 'active', totals: { download: 18000, upload: 2000, total: 20000 }, devices: [{ name: 'Live MacBook', download_rate: 3000, upload_rate: 2000, total: 5000 }] })
    case '/api/v1/v2/traffic?window=24h': return Response.json({ totals, devices: [{ id: 'd1', name: 'MacBook', download: 1024, upload: 512, total: 1536 }], host_apps: [{ name: 'Safari', download: 3000, upload: 2000, total: 5000 }], coverage_note: 'Accounting has partial coverage.' })
    case '/api/v1/v2/providers': return Response.json({ providers: [{ ...provider, available: true }, { id: 'office-http', name: 'Office VPN', kind: 'http', state: 'ready', available: true }, { id: 'external', name: 'External tunnel', kind: 'tun' }], active_provider_id: provider.id, effective_provider_id: provider.id, effective_provider: { ...provider, available: true }, udp_status: 'verified' })
    case '/api/v1/v2/quality': return Response.json({ state: 'ok', router_ms: 0.6, domestic_ms: 52, vpn_ms: 1120, vpn_ip: '203.0.113.10', direct_ipv4_status: 'ok' })
    case '/api/v1/v2/providers/select':
    case '/api/v1/v2/providers/refresh': return Response.json({ ok: true })
    case '/api/v1/v2/logs': return Response.json({ gateway: ['passcode=mock-log-secret'], entries: [{ source: 'control', stream: 'stdout', level: 'info', message: 'control service ready' }, { source: 'gateway', stream: 'stdout', level: 'warn', message: 'passcode=mock-log-secret' }], active_connections_state: 'ok', connections: [{ id: 'one', source_ip: '192.168.1.23', destination: 'example.test', route: 'UNKNOWN', chains: ['DIRECT'], rule: 'GeoIP', upload: 1, download: 2 }], operations: [{ id: 'one', kind: 'reload', state: 'succeeded' }] })
    case '/api/v1/diagnostics': return Response.json({ logs: { control: ['control service ready'] }, connections: { connections: [
      { id: 'one', metadata: { sourceIP: '192.168.1.23', host: 'example.test' }, chains: ['DIRECT'], rule: 'GeoIP', upload: 1, download: 2 },
    ] } })
    case '/api/v1/v2/router/compatibility': return Response.json({ adapter_id: 'generic_manual', deployment_mode: 'guided_manual', mode_label: '通用配置向导', vendor: 'generic', model: 'Test Router', supports_auto_apply: false, supports_auto_revert: false })
    case '/api/v1/v2/settings': return Response.json({ gateway, dns, background_services: { helper: 'running', control: 'running' }, version: '1.0.0', commit: '0123456', allowed_actions: { start: true, stop: true, reload: true } })
    case '/api/v1/gateway/start': return Response.json({ id: 'start-one', kind: 'start', state: 'succeeded' })
    default: throw new Error(`Unhandled fixture path ${path}`)
  }
}

const fetchMock = vi.fn(async (path, init) => fixture(path, init))
let style

beforeEach(() => {
  deployed = false
  signedIn = true
  proxyEnabled = true
  webApi.clearSession()
  localStorage.clear()
  history.replaceState(null, '', '/')
  fetchMock.mockReset().mockImplementation(async (path, init) => fixture(path, init))
  vi.stubGlobal('fetch', fetchMock)
  style = document.createElement('style')
  style.textContent = css
  document.head.append(style)
})

afterEach(() => { cleanup(); style.remove(); vi.unstubAllGlobals() })

async function visit(path) {
  history.replaceState(null, '', path)
  render(<Desktop />)
  return userEvent.setup()
}

describe('FlowWatch V3 desktop regressions', () => {
  it('renders cockpit Overview without deployment panel and supports dark theme toggle', async () => {
    deployed = true
    const user = await visit('/dashboard')
    expect(await screen.findByText(/Office VPN/)).toBeTruthy()
    expect(screen.getAllByText('192.168.1.20').length).toBeGreaterThan(0)
    expect(screen.getByText('18 kB/s')).toBeTruthy()
    expect(screen.getByText('DNS warning')).toBeTruthy()
    expect(screen.getByRole('img', { name: /实时下载与上传速率双曲线图/ })).toBeTruthy()
    expect(screen.queryByRole('button', { name: '一键部署' })).toBeNull()
    expect(screen.queryByRole('button', { name: '一键解除部署' })).toBeNull()
    expect(screen.queryByText('21.4%')).toBeNull()
    await user.click(screen.getByRole('button', { name: '切换到深色主题' }))
    expect(document.documentElement.dataset.flowwatchTheme).toBe('dark')
    expect(screen.getByRole('navigation', { name: '管理页面' }).querySelectorAll('a')).toHaveLength(7)
  })

  it('signs in with passcode and sends login CSRF token on logout', async () => {
    signedIn = false
    const user = await visit('/settings')
    await user.type(await screen.findByLabelText('管理员口令'), 'mock-login-code')
    await user.click(screen.getByRole('button', { name: '登录' }))
    await user.click(await screen.findByRole('button', { name: '关于与版本' }))
    expect((await screen.findAllByText('V1.0.0')).length).toBeGreaterThanOrEqual(2)
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/auth/login', expect.objectContaining({ method: 'POST', body: '{"passcode":"mock-login-code"}', credentials: 'same-origin' }))
    await user.click(screen.getByRole('button', { name: '管理员与安全' }))
    await user.click(await screen.findByRole('button', { name: '退出登录' }))
    expect(await screen.findByRole('heading', { name: '管理员登录' })).toBeTruthy()
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/auth/logout', expect.objectContaining({ method: 'POST', headers: expect.objectContaining({ 'X-CSRF-Token': 'mock-login-csrf' }) }))
    expect(document.body.textContent).not.toContain('mock-login-csrf')
  })

  it('checks the session for missing CSRF token and blocks mutation if unavailable', async () => {
    fetchMock.mockResolvedValueOnce(Response.json({ authenticated: true }))
    await webApi.session()
    await webApi.proxy('one', true)
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/v2/devices/one/proxy', expect.objectContaining({
      headers: expect.objectContaining({ 'X-CSRF-Token': 'mock-session-csrf' }),
    }))
    fetchMock.mockClear()
    webApi.clearSession()
    fetchMock.mockResolvedValueOnce(Response.json({ authenticated: true }))
    await expect(webApi.proxy('one', false)).rejects.toThrow('CSRF token unavailable')
    expect(fetchMock).toHaveBeenCalledTimes(1)
  })

  it('returns to sign-in when an authenticated API call receives 401', async () => {
    fetchMock.mockImplementationOnce(async () => Response.json({ authenticated: true, csrf_token: 'mock-session-csrf' }))
      .mockImplementationOnce(async () => Response.json({}, { status: 401 }))
    await visit('/overview')
    expect(await screen.findByLabelText('管理员口令')).toBeTruthy()
  })

  it('switches confirmed device inside drawer and separates 3-dimension status cleanly', async () => {
    const user = await visit('/devices')
    const neighborRow = within(await screen.findByRole('row', { name: /ARP neighbor/ }))
    expect(neighborRow.getAllByText('未接管').length).toBeGreaterThanOrEqual(1)
    expect(neighborRow.queryByRole('checkbox')).toBeNull()
    await user.click(screen.getByRole('button', { name: 'MacBook' }))
    const detail = within(await screen.findByRole('dialog'))
    const toggle = detail.getByRole('switch')
    expect(toggle.getAttribute('aria-checked')).toBe('true')
    await user.click(toggle)
    await waitFor(() => expect(toggle.getAttribute('aria-checked')).toBe('false'))
    expect(detail.getAllByText('手动直连').length).toBeGreaterThanOrEqual(2)
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/v2/devices/macbook%2Fwork/proxy', expect.objectContaining({
      method: 'POST',
      headers: expect.objectContaining({ 'X-CSRF-Token': 'mock-session-csrf' }),
      body: JSON.stringify({ enabled: false, ip: '192.168.1.23', mac: 'aa:bb:cc:dd:ee:ff' }),
    }))
    await user.keyboard('{Escape}')
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('shows Traffic views, real coverage notes, and honest live/historical fallback', async () => {
    const user = await visit('/traffic')
    expect(await screen.findByText('Safari')).toBeTruthy()
    expect(screen.getByText(/Accounting has partial coverage/)).toBeTruthy()
    await user.click(screen.getByRole('button', { name: '实时' }))
    await user.click(screen.getByRole('tab', { name: '设备排行' }))
    expect(await screen.findByText('Live MacBook')).toBeTruthy()
  })

  it('shows 5-item VPN capability matrix and blocks unverified external TUN selection', async () => {
    const user = await visit('/providers')
    expect(await screen.findByText('TCP IPv4')).toBeTruthy()
    expect(screen.getByText('UDP IPv4')).toBeTruthy()
    expect(screen.getByText('TCP IPv6')).toBeTruthy()
    expect(screen.getByText('UDP IPv6')).toBeTruthy()
    expect(screen.getByText('DNS 转发')).toBeTruthy()
    const select = await screen.findByRole('combobox', { name: '切换出口协议' })
    expect(within(select).queryByRole('option', { name: /External/i })).toBeNull()
    await user.selectOptions(screen.getByRole('combobox', { name: '切换出口协议' }), 'office-http')
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/v2/providers/select', expect.objectContaining({ body: '{"provider_id":"office-http"}' }))
    await user.click(screen.getByRole('button', { name: '刷新检测' }))
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/v2/providers/refresh', expect.objectContaining({ method: 'POST' }))
  })

  it('renders Runtime Center with resources, credential redaction, and connection filters', async () => {
    const user = await visit('/logs')
    const hits = await screen.findAllByText(/control service ready/)
    await user.click(hits[0])
    expect((await screen.findAllByText(/passcode=\[已隐藏\]/)).length).toBeGreaterThanOrEqual(1)
    expect(document.body.textContent).not.toContain('mock-log-secret')
    expect(screen.getByText('21.4%')).toBeTruthy()
    await user.click(screen.getByRole('tab', { name: /活跃连接/ }))
    await screen.findByText('example.test')
    await user.selectOptions(screen.getByLabelText('出口筛选'), 'VPN')
    expect(screen.queryByText('example.test')).toBeNull()
    await user.selectOptions(screen.getByLabelText('出口筛选'), 'UNKNOWN')
    expect(screen.getByText('example.test')).toBeTruthy()
  })

  it('hosts Settings sub-sections including Gateway deploy/restore and allowed_actions gates', async () => {
    fetchMock.mockImplementation(async (url, init) => {
      if (url === '/api/v1/v2/settings') return Response.json({
        version: '1.0.0', commit: 'abcdef1234567890', short_commit: 'abcdef1',
        gateway, dns, background_services: { helper: 'running', control: 'running' },
        allowed_actions: { start: false, stop: false, reload: false },
        disabled_reasons: { stop: '正在等待客户端续租，禁止提前停止转发服务' },
      })
      return fixture(url, init)
    })
    const user = await visit('/deployment')
    expect(await screen.findByText('V1.0.0')).toBeTruthy()
    await user.click(await screen.findByRole('button', { name: '自动预览并一键部署' }))
    await screen.findByRole('button', { name: '一键解除部署' })
    await user.click(screen.getByRole('button', { name: '一键解除部署' }))
    await user.click(screen.getByRole('button', { name: '取消' }))
    await user.click(screen.getByRole('button', { name: '一键解除部署' }))
    await user.click(screen.getByRole('button', { name: '确认解除并恢复' }))
    await screen.findByRole('button', { name: '自动预览并一键部署' })
    await user.click(screen.getByRole('link', { name: /设置/ }))
    await user.click(await screen.findByRole('button', { name: '高级维护' }))
    await user.click(screen.getByText(/展开网关进程控制/))
    expect(screen.getByRole('button', { name: '停止网关' }).disabled).toBe(true)
    expect(screen.getByText(/正在等待客户端续租，禁止提前停止转发服务/)).toBeTruthy()
  })

  it('requests router auth on demand inside Settings Gateway Management', async () => {
    let authorized = false
    const attempts = []
    fetchMock.mockImplementation(async (path, init) => {
      if (path.endsWith('/deployment/auth')) {
        if (!init?.body) return Response.json({ authenticated: false, router_model: 'Test Router', router_ip: '192.168.1.1' })
        const body = JSON.parse(init.body)
        if (body.router_password !== 'correct') return Response.json({ error: { code: 'router_auth_failed' } }, { status: 401 })
        authorized = true
        return Response.json({ authenticated: true })
      }
      if (path.endsWith('/deployment') && init?.body) {
        attempts.push(JSON.parse(init.body))
        if (!authorized) return Response.json({ blocker_code: 'router_auth_required' }, { status: 409 })
      }
      return fixture(path, init)
    })
    const user = await visit('/deployment')
    await user.click(await screen.findByRole('button', { name: '自动预览并一键部署' }))
    await screen.findByLabelText('路由器密码')
    await user.keyboard('{Escape}')
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(attempts).toHaveLength(1)
    await user.click(screen.getByRole('button', { name: '自动预览并一键部署' }))
    await user.type(await screen.findByLabelText('路由器密码'), 'wrong{Enter}')
    await screen.findByText(/路由器密码错误/)
    expect(attempts).toHaveLength(2)
    await user.type(await screen.findByLabelText('路由器密码'), 'correct{Enter}')
    await screen.findByRole('button', { name: '一键解除部署' })
    expect(attempts).toHaveLength(3)
    for (const body of attempts) expect(body.router_password).toBeUndefined()
  })

  it('keeps legacy DeploymentPanel safety checks passing', async () => {
    vi.useFakeTimers()
    try {
      await act(async () => { render(<DeploymentPanel />) })
      expect(screen.getByText('一键部署').disabled).toBe(false)
      fetchMock.mockRejectedValue(new Error('offline'))
      await act(() => vi.advanceTimersByTimeAsync(8500))
      expect(screen.getByText('一键部署').disabled).toBe(true)
    } finally {
      vi.useRealTimers()
    }
  })

  it('protects infrastructure roles and surfaces detailed batch failure summary', async () => {
    const batchPath = '/api/v1/v2/devices/batch-proxy'
    const prot = ['gateway_host', 'main_router', 'mesh_node', 'infrastructure', 'identity_conflict'].map((role, i) => ({
      id: role, name: role, role, ip: `192.168.1.${i + 1}`, mac: `aa:bb:cc:dd:ee:0${i}`, protected: true,
      identity_group: role === 'identity_conflict' ? 'identity_pending' : 'protected',
    }))
    const client = { id: 'c1', name: 'Client 1', ip: '192.168.1.31', mac: 'aa:bb:cc:dd:ee:11', presence: 'online', identity_group: 'current', policy_source: 'MANUAL_DIRECT', effective_state: 'direct' }
    fetchMock.mockImplementation(async (url, init) => {
      if (url === '/api/v1/v2/devices') return Response.json({ policy_mutable: true, devices: [...prot, client] })
      if (url === batchPath) return Response.json({ ok: false, target_count: 1, effective: 0, pending: 0, failed: 1, aborted: true, not_executed: 0, results: [{ id: 'c1', name: 'Client 1', status: 'failed', reason: '策略同步失败' }] })
      return fixture(url, init)
    })
    const user = await visit('/devices')
    await user.click(await screen.findByRole('tab', { name: '身份待核验 (1)' }))
    expect(await screen.findByRole('button', { name: 'identity_conflict' })).toBeTruthy()
    await user.click(screen.getByRole('tab', { name: '受保护 (4)' }))
    expect(await screen.findByRole('button', { name: 'main_router' })).toBeTruthy()
    await user.click(screen.getByRole('tab', { name: '当前设备 (1)' }))
    await user.click(screen.getByRole('button', { name: '全部开启默认分流' }))
    await user.click(await screen.findByRole('button', { name: '确认全部开启' }))
    expect(await screen.findByText(/Client 1：策略同步失败/)).toBeTruthy()
  })

  it('guides un-authorized browser to Applications launcher during first-run setup', async () => {
    fetchMock.mockImplementation(async (url, init) => {
      if (url === '/api/v1/auth/session') return Response.json({ authenticated: false, needs_setup: true, setup_authorized: false })
      return fixture(url, init)
    })
    await visit('/overview')
    expect(await screen.findByText('首次管理员初始化')).toBeTruthy()
    expect(screen.getByRole('button', { name: '我已打开，重新检测' })).toBeTruthy()
  })

  it('validates and completes authorized first-run admin setup with show/hide toggle', async () => {
    let initialized = false
    fetchMock.mockImplementation(async (url, init) => {
      if (url === '/api/v1/auth/session') {
        return initialized
          ? Response.json({ authenticated: true, needs_setup: false, csrf_token: 'post-setup-csrf' })
          : Response.json({ authenticated: false, needs_setup: true, setup_authorized: true, csrf_token: 'setup-csrf' })
      }
      if (url === '/api/v1/auth/setup') {
        const body = JSON.parse(String(init?.body))
        expect(init?.headers?.['X-CSRF-Token']).toBe('setup-csrf')
        expect(body.password).toBe('FlowWatch!2026')
        expect(body.confirm_password).toBe('FlowWatch!2026')
        initialized = true
        return Response.json({ authenticated: true, needs_setup: false, csrf_token: 'post-setup-csrf' })
      }
      return fixture(url, init)
    })
    const user = await visit('/overview')
    const pwInput = await screen.findByLabelText('管理员密码')
    const confirmInput = screen.getByLabelText('确认密码')
    expect(pwInput.getAttribute('type')).toBe('password')
    await user.click(screen.getByRole('button', { name: '显示密码' }))
    expect(pwInput.getAttribute('type')).toBe('text')
    await user.click(screen.getByRole('button', { name: '隐藏密码' }))
    expect(pwInput.getAttribute('type')).toBe('password')
    await user.type(pwInput, 'short')
    await user.type(confirmInput, 'short')
    await user.click(screen.getByRole('button', { name: '保存并进入控制台' }))
    expect(await screen.findByText('管理员密码至少需要 8 个字符。')).toBeTruthy()
    await user.clear(pwInput)
    await user.clear(confirmInput)
    await user.type(pwInput, 'FlowWatch!2026')
    await user.type(confirmInput, 'Mismatch!2026')
    await user.click(screen.getByRole('button', { name: '保存并进入控制台' }))
    expect(await screen.findByText('两次输入的密码不一致，请重新确认。')).toBeTruthy()
    await user.clear(confirmInput)
    await user.type(confirmInput, 'FlowWatch!2026')
    await user.click(screen.getByRole('button', { name: '保存并进入控制台' }))
    expect(await screen.findByRole('heading', { name: /网络总览/ })).toBeTruthy()
  })
})
