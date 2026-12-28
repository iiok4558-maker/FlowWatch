// @vitest-environment jsdom
import { cleanup, render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { FlowWatchProvider } from '../state/FlowWatchContext'
import { ProvidersPage } from './pages/ProvidersPage'
import { TrafficPage } from './pages/TrafficPage'

afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

describe('R4.1 / R4.1.2 real frontend interaction checks', () => {
  it('shows dynamic WireGuard fields and blocks saving missing required keys', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (url.includes('/providers/custom')) return Response.json({ providers: [], selection: {} })
      return Response.json({ gateway_state: 'running', providers: [], services: [] })
    }))
    const user = userEvent.setup()
    render(<FlowWatchProvider activePage="providers" initialVersion="3.3.0"><ProvidersPage /></FlowWatchProvider>)

    await user.click(await screen.findByRole('button', { name: '添加 VPN' }))
    await user.selectOptions(screen.getByLabelText('VPN 协议类型'), 'wireguard')
    expect(screen.getByLabelText('服务端公钥')).toBeTruthy()
    expect(screen.getByLabelText('客户端私钥')).toBeTruthy()
    expect(screen.getByLabelText('本机隧道 IPv4')).toBeTruthy()
    expect(screen.getByLabelText('本机隧道 IPv6')).toBeTruthy()

    await user.type(screen.getByLabelText('VPN 名称'), 'My WG')
    await user.click(screen.getByRole('button', { name: '保存配置' }))
    expect(await screen.findByText(/缺少必填字段.*服务端公钥.*客户端私钥/)).toBeTruthy()
  })

  it('fetches real dual-stack API when switching TrafficPage to IPv6 filter', async () => {
    const fetchSpy = vi.fn(async (url: string) => {
      if (url.includes('/api/v1/v2/traffic/dual-stack?family=ipv6')) {
        return Response.json({
          family: 'ipv6',
          window: '24h',
          schema_ready: true,
          measurement_state: 'active',
          totals: { direct: 400, vpn: 1200, unknown: 0, upload: 500, download: 1100, total: 1600 },
          devices: [],
        })
      }
      return Response.json({ measurement_state: 'active', gateway_state: 'running', totals: { download: 0, upload: 0, total: 0 }, devices: [] })
    })
    vi.stubGlobal('fetch', fetchSpy)
    const user = userEvent.setup()
    render(<FlowWatchProvider activePage="traffic" initialVersion="3.3.0"><TrafficPage /></FlowWatchProvider>)

    await user.click(await screen.findByRole('button', { name: 'IPv6' }))
    await waitFor(() => {
      expect(fetchSpy).toHaveBeenCalledWith('/api/v1/v2/traffic/dual-stack?family=ipv6&window=24h', expect.anything())
    })
    expect(await screen.findByText(/IPV6 账本视图.*active/)).toBeTruthy()
  })

  it('shows friendly compatibility notice (not raw error) when Ledger V3 migration has not run', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (url.includes('/api/v1/v2/traffic/dual-stack')) {
        return Response.json({
          family: 'ipv4',
          window: '24h',
          schema_ready: false,
          accounting_enabled: true,
          measurement_state: 'SCHEMA_NOT_READY',
          totals: { direct: 0, vpn: 0, unknown: 0, upload: 0, download: 0, total: 0 },
          devices: [],
        })
      }
      return Response.json({ measurement_state: 'active', gateway_state: 'running', totals: { download: 0, upload: 0, total: 0 }, devices: [] })
    }))
    const user = userEvent.setup()
    render(<FlowWatchProvider activePage="traffic" initialVersion="3.3.0"><TrafficPage /></FlowWatchProvider>)

    await user.click(await screen.findByRole('button', { name: 'IPv4' }))
    expect(await screen.findByText(/当前使用兼容账本，双栈统计尚未启用/)).toBeTruthy()
    expect(screen.getByText(/SCHEMA_NOT_READY/)).toBeTruthy()
  })

  it('switches KPI totals and device ranking rows to dual-stack API values and clears stale data on error', async () => {
    let failNext = false
    vi.stubGlobal('fetch', vi.fn(async (url: string) => {
      if (url.includes('/api/v1/v2/traffic/dual-stack?family=ipv6')) {
        if (failNext) return new Response(JSON.stringify({ error: { message: 'boom' } }), { status: 502 })
        return Response.json({
          family: 'ipv6',
          window: '24h',
          schema_ready: true,
          measurement_state: 'ACTIVE',
          totals: { direct: 0, vpn: 2048, unknown: 0, upload: 512, download: 1536, total: 2048 },
          devices: [{ device_id: 'dev-v6-only', direct: 0, vpn: 2048, unknown: 0, upload: 512, download: 1536, total: 2048 }],
        })
      }
      if (url.includes('/api/v1/v2/traffic/dual-stack?family=ipv4')) {
        return Response.json({
          family: 'ipv4',
          window: '24h',
          schema_ready: true,
          measurement_state: 'ACTIVE',
          totals: { direct: 100, vpn: 200, unknown: 0, upload: 100, download: 200, total: 300 },
          devices: [],
        })
      }
      return Response.json({
        measurement_state: 'active',
        gateway_state: 'running',
        totals: { download: 99999, upload: 0, total: 99999, vpn: { total: 99999 } },
        devices: [{ device_id: 'dev-v4-only', name: 'IPv4 Device', download: 99999, upload: 0, total: 99999 }],
      })
    }))
    const user = userEvent.setup()
    render(<FlowWatchProvider activePage="traffic" initialVersion="3.3.0"><TrafficPage /></FlowWatchProvider>)

    await user.click(await screen.findByRole('button', { name: 'IPv6' }))
    expect(await screen.findByText(/IPV6 账本视图.*2 KB/)).toBeTruthy()
    await user.click(screen.getByRole('tab', { name: '设备排行' }))
    expect(await screen.findByText('dev-v6-only')).toBeTruthy()
    expect(screen.queryByText('IPv4 Device')).toBeNull()

    failNext = true
    await user.click(screen.getByRole('button', { name: 'IPv4' }))
    await user.click(screen.getByRole('button', { name: 'IPv6' }))
    expect(await screen.findByText(/已清空陈旧数据/)).toBeTruthy()
  })

  it('does not show false success when DELETE fails in ProvidersPage', async () => {
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
      if (url.includes('/providers/custom/p1') && init?.method === 'DELETE') {
        return new Response(JSON.stringify({ error: { message: 'fail-closed reload refused' } }), { status: 502 })
      }
      if (url.includes('/providers/custom')) {
        return Response.json({
          providers: [{ id: 'p1', name: 'FailNode', kind: 'socks5', server: '127.0.0.1', port: 10808 }],
          selection: { ipv4_provider_id: 'p1' },
        })
      }
      return Response.json({ gateway_state: 'running', providers: [], services: [] })
    }))
    const user = userEvent.setup()
    render(<FlowWatchProvider activePage="providers" initialVersion="3.3.0"><ProvidersPage /></FlowWatchProvider>)

    await user.click(await screen.findByRole('button', { name: '添加 VPN' }))
    await user.click(await screen.findByRole('button', { name: '删除' }))
    expect(await screen.findByText(/fail-closed reload refused/)).toBeTruthy()
    expect(screen.getByText(/FailNode/)).toBeTruthy()
  })
})
