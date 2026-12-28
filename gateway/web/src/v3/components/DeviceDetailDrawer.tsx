import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { webApi } from '../../api'
import { useAction } from '../../DesktopUI'
import { useFlowWatch } from '../../state/FlowWatchContext'
import {
  deviceConfirmed,
  deviceLabel,
  deviceToggleChecked,
  deviceTypeLabels,
  formatDateTime,
  getDeviceDimensions,
  ipv6AddressType,
  isDeviceMutable,
  isOrdinaryDevice,
  isProtectedOrPendingIdentity,
  MISSING,
  redact,
  roleLabels,
} from '../../state/model'
import { DeviceTypeIcon, Icon } from '../icons'
import { Badge, Card, ConnectionsTable, EmptyState, FactsList, fmtBytes, HourlyBars, routeName, ThroughputChart } from '../ui'

export function DeviceDetailDrawer() {
  const store = useFlowWatch()
  const deviceId = store.drawerDeviceId
  const device = store.deviceList.find(d => d.id && d.id === deviceId)
  const trafficRow = device
    ? store.traffic24h.data?.devices?.find(t => (device.mac && t.mac === device.mac) || (device.id && t.id === device.id) || (device.id && t.device_id === device.id))
    : undefined

  const [editing, setEditing] = useState(false)
  const [samples, setSamples] = useState<Array<{ ts: number; download?: number; upload?: number }>>([])
  const action = useAction(() => { void store.refreshAfterPolicyChange() })
  const renameAction = useAction(() => { void store.refreshAfterRename() }, '保存设备名称失败，请重试。')

  useEffect(() => {
    setEditing(false)
    setSamples([])
  }, [deviceId])

  useEffect(() => {
    if (!device?.live || !store.devices.updatedAt) return
    setSamples(prev => {
      if (prev.length && prev[prev.length - 1].ts === store.devices.updatedAt) return prev
      return [...prev.slice(-29), { ts: store.devices.updatedAt!, download: device.live?.download, upload: device.live?.upload }]
    })
  }, [device?.live?.download, device?.live?.upload, store.devices.updatedAt])

  useEffect(() => {
    if (!deviceId) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (editing) {
          e.preventDefault()
          setEditing(false)
        } else {
          store.closeDeviceDrawer()
        }
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [deviceId, editing, store])

  if (!deviceId || !device) return null

  const policyMutable = !!store.devices.data && !store.devices.error && store.devices.data.policy_mutable === true
  const defaultPolicy = store.devices.data?.default_policy
  const dims = getDeviceDimensions(device, { policyMutable, defaultPolicy })
  const isProtected = isProtectedOrPendingIdentity(device)
  const mutable = isDeviceMutable(device, policyMutable)
  const checked = deviceToggleChecked(device, defaultPolicy)
  const parts = device.parts ?? (trafficRow as { parts?: typeof device.parts } | undefined)?.parts ?? []
  const hourly = device.hourly ?? (trafficRow as { hourly?: (number | null)[] } | undefined)?.hourly
  const conns = (store.logs.data?.connections ?? []).filter(
    c => !!device.ip && c.source_ip === device.ip && (!c.device_id || c.device_id === device.id),
  )
  const uniqueDomains = [...new Set(conns.map(c => c.destination ? redact(c.destination) : '').filter(Boolean))].slice(0, 12)
  const observedRoutes = [...new Set([
    ...conns.map(c => c.route).filter(Boolean),
    ...parts.filter(p => (p.download_bytes + p.upload_bytes) > 0).map(p => p.egress_type),
  ])] as string[]
  const observedEgressLabel = observedRoutes.length
    ? observedRoutes.map(r => routeName(r)).join(' / ')
    : '尚未观测到出口'

  function handleSaveAlias(e: FormEvent<HTMLFormElement>) {
    e.preventDefault()
    if (!device?.id) return
    const nextName = String(new FormData(e.currentTarget).get('alias') ?? '').trim()
    void renameAction.run(async () => {
      await webApi.alias(device.id!, nextName)
      setEditing(false)
    }, nextName ? '设备名称已更新并同步全站。' : '已恢复自动识别名称。')
  }

  return (
    <div className="fw-overlay" onClick={store.closeDeviceDrawer}>
      <aside className="fw-drawer" role="dialog" aria-modal="true" aria-label="设备详情" onClick={e => e.stopPropagation()}>
        <div className="fw-drawer-head">
          <div style={{ minWidth: 0 }}>
            <h2>
              <DeviceTypeIcon type={device.device_type} role={device.role} size={20} />
              <span>{deviceLabel(device)}</span>
            </h2>
            <div className="fw-action-row" style={{ marginTop: 8 }}>
              <Badge tone={dims.presence.tone}>{dims.presence.label}</Badge>
              <Badge tone={dims.policy.tone} dot={false}>{dims.policy.label}</Badge>
              <Badge tone={dims.effective.tone}>{dims.effective.label}</Badge>
            </div>
          </div>
          <div className="fw-action-row">
            {device.mac && (
              <button type="button" className="fw-btn fw-btn-sm" onClick={() => setEditing(v => !v)}>
                <Icon name="edit" size={14} /> {editing ? '取消改名' : '修改名称'}
              </button>
            )}
            <button type="button" className="fw-icon-btn" aria-label="关闭设备详情" autoFocus onClick={store.closeDeviceDrawer}>
              <Icon name="x" size={18} />
            </button>
          </div>
        </div>

        {editing && device.mac && (
          <Card title="修改设备名称" subtitle="仅修改展示名称，不影响 MAC 身份识别与保护规则">
            <form className="fw-inline-edit" onSubmit={handleSaveAlias}>
              <input aria-label="设备别名" name="alias" maxLength={48} defaultValue={device.alias || device.name || ''} placeholder="输入易识别的名称，例如：客厅电视" autoFocus />
              <button type="submit" className="fw-btn fw-btn-primary fw-btn-sm" disabled={renameAction.pending}>保存</button>
              <button type="button" className="fw-btn fw-btn-sm" onClick={() => setEditing(false)}>取消</button>
              {device.alias && (
                <button type="button" className="fw-btn fw-btn-sm" disabled={renameAction.pending} onClick={() => {
                  void renameAction.run(async () => {
                    await webApi.alias(device.id!, '')
                    setEditing(false)
                  }, '已恢复自动识别名称。')
                }}>恢复自动名称</button>
              )}
            </form>
            {renameAction.feedback}
          </Card>
        )}
        {!editing && renameAction.feedback}
        {action.feedback}

        <Card title="身份与网络信息">
          <FactsList rows={[
            ['设备类型', (device.device_type && (deviceTypeLabels[device.device_type] || device.device_type)) || (device.role && roleLabels[device.role]) || '未知'],
            ['厂商', device.vendor || MISSING],
            ['原始识别名称', device.name || MISSING],
            ['名称来源', device.name_source === 'mdns' ? 'Bonjour / mDNS' : device.name_source || MISSING],
            ['IPv4 地址', <span className="fw-mono">{device.ip || MISSING}</span>],
            ['IPv6 地址', device.ipv6?.length
              ? <div>{device.ipv6.map(ip => <div key={ip} className="fw-mono">{ip} <span className="fw-chip">{ipv6AddressType(ip)}</span></div>)}</div>
              : '未观测到地址'],
            ['IPv6 状态', device.ipv6_status || (device.ipv6?.length ? '已观测到地址' : '未观测到地址')],
            ['MAC 地址', <span className="fw-mono">{device.mac || MISSING}</span>],
            ['最近活跃', <span className="fw-mono">{formatDateTime(device.last_seen)}</span>],
          ]} />
          {device.role === 'gateway_host' && device.interfaces?.map(nic => (
            <div key={nic.interface} className="fw-notice">
              <strong>{nic.label ? `${nic.label} · ${nic.interface}` : nic.interface}</strong>
              <div className="fw-mono">IPv4 {nic.ipv4 || MISSING} · MAC {nic.mac || MISSING}</div>
              {nic.ipv6?.length ? <div className="fw-mono">IPv6 {nic.ipv6.join('、')}</div> : null}
            </div>
          ))}
        </Card>

        <Card title="网络策略与当前出口" subtitle={dims.effective.reason || dims.policy.sourceLabel}>
          <FactsList rows={[
            ['在线状态', <Badge tone={dims.presence.tone}>{dims.presence.label}</Badge>],
            ['网络策略', <Badge tone={dims.policy.tone} dot={false}>{dims.policy.label}</Badge>],
            ['策略来源', dims.policy.sourceLabel || MISSING],
            ['生效状态', <Badge tone={dims.effective.tone}>{dims.effective.label}</Badge>],
            ['实际观测出口', isProtected ? '不纳入网关代理' : observedEgressLabel],
          ]} />
          {mutable && (
            <div className="fw-action-row" style={{ marginTop: 12 }}>
              <button
                type="button"
                role="switch"
                className="fw-switch"
                aria-label={`${deviceLabel(device)} 智能分流开关`}
                aria-checked={checked}
                disabled={action.pending}
                onClick={() => void action.run(async () => {
                  const res = await webApi.proxy(device.id!, !checked, { ip: device.ip, mac: device.mac, name: device.name })
                  if (!res.ok) throw new Error('Proxy update failed')
                  return res
                }, res => (res.result_state ? res.result_state === 'pending' : !deviceConfirmed(device))
                  ? '分流偏好已保存，等待设备生效。'
                  : res.enabled ? '已切换为 VPN 智能分流。' : '已切换为手动直连例外。')}
              >
                <i aria-hidden="true" />
                {checked ? 'VPN 智能分流' : '手动直连'}
              </button>
              {isOrdinaryDevice(device) && (device.policy_source === 'MANUAL_DIRECT' || device.policy_source === 'MANUAL_SMART_SPLIT') && (
                <button
                  type="button"
                  className="fw-btn fw-btn-sm"
                  disabled={action.pending}
                  onClick={() => void action.run(() => webApi.resetPolicy(device.id!), '已恢复默认智能分流策略。')}
                >
                  恢复默认策略
                </button>
              )}
            </div>
          )}
        </Card>

        {!isProtected && (
          <>
            <Card title="实时速率（当前查看窗口）">
              <ThroughputChart samples={samples} latest={device.live} showWindowSwitch={false} height={126} />
            </Card>
            <Card title="24 小时及出口分布" subtitle={parts.length ? '基于 Mihomo 会话账本真实归因' : '仅展示已采集流量'}>
              <div className="fw-kpi-row">
                <div className="fw-kpi">
                  <span>24h 总计</span>
                  <strong className="fw-mono">{fmtBytes(device.traffic?.total ?? trafficRow?.total)}</strong>
                </div>
                <div className="fw-kpi">
                  <span>下载</span>
                  <strong className="fw-mono">{fmtBytes(device.traffic?.download ?? trafficRow?.download_24h ?? trafficRow?.download)}</strong>
                </div>
                <div className="fw-kpi">
                  <span>上传</span>
                  <strong className="fw-mono">{fmtBytes(device.traffic?.upload ?? trafficRow?.upload_24h ?? trafficRow?.upload)}</strong>
                </div>
              </div>
              <HourlyBars hourly={hourly} />
              {parts.length > 0 && (() => {
                const vpnBytes = parts.filter(p => (p.egress_type || '').toUpperCase() === 'VPN').reduce((a, p) => a + p.download_bytes + p.upload_bytes, 0)
                const directBytes = parts.filter(p => (p.egress_type || '').toUpperCase() === 'DIRECT').reduce((a, p) => a + p.download_bytes + p.upload_bytes, 0)
                const unkBytes = parts.filter(p => !['VPN', 'DIRECT'].includes((p.egress_type || '').toUpperCase())).reduce((a, p) => a + p.download_bytes + p.upload_bytes, 0)
                const sum = vpnBytes + directBytes + unkBytes
                return (
                  <div style={{ marginTop: 10 }}>
                    {sum > 0 && (
                      <div className="fw-dist-bar" style={{ marginBottom: 8 }} aria-label="设备 DIRECT 与 VPN 流量分布">
                        {vpnBytes > 0 && <span className="seg-vpn" style={{ width: `${(100 * vpnBytes) / sum}%` }} />}
                        {directBytes > 0 && <span className="seg-direct" style={{ width: `${(100 * directBytes) / sum}%` }} />}
                        {unkBytes > 0 && <span className="seg-unknown" style={{ width: `${(100 * unkBytes) / sum}%` }} />}
                      </div>
                    )}
                    <FactsList rows={parts.map(p => [
                      routeName(p.egress_type),
                      <span className="fw-mono">↓ {fmtBytes(p.download_bytes)} · ↑ {fmtBytes(p.upload_bytes)}</span>,
                    ])} />
                  </div>
                )
              })()}
            </Card>
            <Card title="当前活跃连接与域名" subtitle={uniqueDomains.length ? `观测到 ${uniqueDomains.length} 个活跃域名` : '仅在有真实连接证据时显示'}>
              {uniqueDomains.length > 0 && (
                <div className="fw-action-row" style={{ marginBottom: 10 }}>
                  {uniqueDomains.map(dom => <span key={dom} className="fw-chip">{dom}</span>)}
                </div>
              )}
              {store.logs.error
                ? <EmptyState title="活跃连接读取失败" description="请稍后重试或前往运行中心排查。" />
                : <ConnectionsTable rows={conns} state={store.logs.data?.active_connections_state} reason={store.logs.data?.active_connections_reason} compact />}
            </Card>
          </>
        )}
      </aside>
    </div>
  )
}
