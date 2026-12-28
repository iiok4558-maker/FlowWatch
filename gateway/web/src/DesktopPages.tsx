import { RouterAuthModal } from './components/RouterAuthModal'
import { DeploymentPanel } from './components/DeploymentPanel'
import { useEffect, useState } from 'react'
import type { ReactNode } from 'react'
import { RequestError, waitForOperation, webApi } from './api'
import { ReadFeedback, Status, chineseState, useAction, useRead } from './DesktopUI'
import { formatBytes, formatRate } from './trafficFormat'
import type { BatchProxyResult, GatewayAction, TrafficAmounts, TrafficSubject, TrafficTotals, TrafficWindow, WebConnection, WebDevice, WebLogs } from './types'

const missing = '—'
const bytes = (value?: number) => value === undefined ? missing : formatBytes(value)
const rate = (value?: number) => value === undefined ? missing : formatRate(value)
const sum = ({ download, upload, total }: TrafficAmounts) =>
  total ?? (download !== undefined && upload !== undefined ? download + upload : undefined)

function redact(value: string) {
  return value
    .replace(/\b[a-z][a-z\d+.-]*:\/\/[^\s/@]+@/gi, match => match.split('://')[0] + '://[已隐藏]@')
    .replace(/stok=[^/\s"&']+/gi, 'stok=[已隐藏]')
    .replace(/(["']?(?:authorization|cookie|set-cookie|x-csrf-token|csrf_token|access_token|api[_-]?key|token|passcode|password|secret|opensurge_session|code)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|(?:bearer|basic)\s+[^\s,;]+|[^\s&,;}]+)/gi, '$1[已隐藏]')
    .replace(/\b(?:bearer|basic)\s+[a-z\d+/_.=-]+/gi, '[已隐藏]')
    .replace(/((?:authorization|(?:set-)?cookie)\s*:\s*)\[已隐藏\][^\r\n]*/gi, '$1[已隐藏]')
}

function stateTone(state?: string) {
  if (state && ['running', 'active', 'healthy', 'available', 'ready', 'enabled', 'connected', 'online', 'ok', 'effective'].includes(state.toLowerCase())) return 'ok'
  return state ? 'warn' : 'neutral'
}

function routeLabel(route?: string) {
  switch ((route || '').toUpperCase()) {
    case 'DIRECT': return '直连'
    case 'VPN': return 'VPN'
    default: return '未归类'
  }
}

function Panel({ title, action, children }: { title: ReactNode; action?: ReactNode; children?: ReactNode }) {
  return <section className="fw-panel"><div className="fw-panel-head"><h2>{title}</h2>{action}</div>{children}</section>
}

function Facts({ rows }: { rows: Array<[string, ReactNode]> }) {
  return <dl className="fw-facts">{rows.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value ?? missing}</dd></div>)}</dl>
}

function Empty({ children }: { children: ReactNode }) {
  return <p className="fw-empty">{children}</p>
}

const routes = ['direct', 'vpn', 'unknown'] as const
function Distribution({ totals, stopped }: { totals?: TrafficTotals; stopped?: boolean }) {
  const segments = routes.map(key => ({ key, value: sum(totals?.[key] ?? {}) }))
  const total = segments.reduce((current, segment) => current + (segment.value ?? 0), 0)
  return <div className="fw-distribution">
    <div className="fw-meter" aria-hidden="true">{total > 0 && segments.map(({ key, value }) =>
      <span key={key} className={key} style={{ width: `${100 * (value ?? 0) / total}%` }} />)}</div>
    <dl>{segments.map(({ key, value }) => <div key={key}><dt><i className={key} />{routeLabel(key)}</dt><dd>{stopped && !value ? '无采样' : bytes(value)}</dd></div>)}</dl>
  </div>
}

function Sparkline({ live, stale, stopped, note, interval = 3 }: { interval?: number; live?: TrafficAmounts; stale?: boolean; stopped?: boolean; note?: string }) {
  const [samples, setSamples] = useState<TrafficAmounts[]>([])
  useEffect(() => {
    if (live && !stopped) setSamples(previous => [...previous.slice(-29), live])
  }, [live, stopped])
  if (stopped) {
    return <Empty>{note || '网关未运行，当前无实时采样。'}</Empty>
  }
  const peak = Math.max(0, ...samples.flatMap(sample => [sample.download ?? 0, sample.upload ?? 0]))
  const max = Math.max(1, peak)
  function line(key: 'download' | 'upload') {
    const groups: string[][] = [[]]
    samples.forEach((sample, index) => {
      const value = sample[key]
      if (value === undefined) {
        if (groups.at(-1)?.length) groups.push([])
        return
      }
      groups.at(-1)?.push(`${620 - (samples.length - 1 - index) * 620 / 29},${100 - value * 92 / max}`)
    })
    return groups.filter(group => group.length).map((group, index) => group.length === 1
      ? <circle key={index} cx={group[0].split(',')[0]} cy={group[0].split(',')[1]} r="3" />
      : <polyline key={index} points={group.join(' ')} />)
  }

  return <>
    <div className="fw-rates"><div><span>↓ 下载</span><strong>{rate(live?.download)}</strong></div><div><span>↑ 上传</span><strong>{rate(live?.upload)}</strong></div></div>
    <svg className="fw-spark" viewBox="0 0 632 112" preserveAspectRatio="none" role="img" aria-label="当前会话的实时上传下载速率趋势">
      <g transform="translate(6 6)"><path className="fw-gridline" d="M0 8H620M0 39H620M0 70H620M0 101H620" />
        <g className="fw-down">{line('download')}</g><g className="fw-up">{line('upload')}</g>
      </g>
    </svg>
    <small className="fw-chart-note">{stale ? '刷新失败，显示上次采样。' : '峰值 ' + (samples.some(s => s.download !== undefined || s.upload !== undefined) ? rate(peak) : missing) + ' · 每 ' + interval + ' 秒采样 · 最近 30 点'}</small>
  </>
}

function elapsed(start?: string) {
  const seconds = start ? Math.floor((Date.now() - Date.parse(start)) / 1000) : NaN
  return seconds >= 0 ? [Math.floor(seconds / 3600), Math.floor(seconds / 60) % 60, seconds % 60].map(x => String(x).padStart(2, '0')).join(':') : missing
}

function QualityPanel({ available }: { available?: boolean }) {
  const result = useRead(webApi.quality, 15000)
  const raw = result.data
  const state = result.error ? 'failed' : raw?.state || (raw?.checked ? 'ok' : 'probing')
  const stale = state === 'stale' || (!raw?.state && !!raw?.checked && Date.now() - Date.parse(raw.checked) > 240000)
  const hasSample = !!raw?.checked && (state === 'ok' || state === 'stale' || state === 'failed')
  const q = hasSample ? raw : undefined
  const badgeLabel = state === 'stopped' ? '网关未运行'
    : state === 'failed' ? (hasSample ? '探测失败（已保留上次样本）' : '探测失败')
    : stale ? '样本已过期'
    : state === 'probing' ? '采样中'
    : '正常'
  const ms = (n?: number) => state === 'stopped' ? '无采样' : n === undefined ? '未测得' : n + ' ms'
  return <Panel title={<>网络质量与出口 <Status tone={state === 'ok' && !stale ? 'ok' : state === 'stopped' || state === 'probing' ? 'neutral' : 'warn'}>{badgeLabel}</Status></>}
    action={<small>{q?.last_success_at ? '最后成功 ' + new Date(q.last_success_at).toLocaleTimeString('zh-CN') : q?.checked ? '采样于 ' + new Date(q.checked).toLocaleTimeString('zh-CN') : ''}</small>}>
    {raw?.last_error && <p className="fw-sub">探测说明：{redact(raw.last_error)}</p>}
    <Facts rows={[
      ['主路由 · ICMP', ms(q?.router_ms)],
      ['国内 · HTTPS', ms(q?.domestic_ms)],
      ['VPN · HTTPS', available ? ms(q?.vpn_ms) : '服务不可用'],
      ['DIRECT 本机默认出口 IPv4', q?.direct_ip],
      ['VPN 出口 IPv4', available ? q?.vpn_ip : missing],
      ['DIRECT 出口 IPv6', q?.direct_ipv6 || (q?.direct_ipv6_probe?.stage ? `未通（${q.direct_ipv6_probe.stage}）` : undefined)],
      ['VPN 出口 IPv6', available ? (q?.vpn_ipv6 || (q?.vpn_ipv6_probe?.stage ? `未通（${q.vpn_ipv6_probe.stage}）` : undefined)) : missing],
      ['IPv6 状态', q?.ipv6_status_report?.label || raw?.ipv6_status_report?.label || q?.ipv6_policy || raw?.ipv6_policy],
      ['IPv6 说明', q?.ipv6_status_report?.summary || raw?.ipv6_status_report?.summary],
      ['LAN IPv6', q?.ipv6?.join('、') || '未观测到全局地址'],
    ]} />
    <small>{raw?.direct_evidence_note || '约 3 分钟检测一次 · 本机默认出口可能受系统 VPN/TUN 影响，不可单独作为真实直连证据。'}</small>
  </Panel>
}

function Clients({ rows }: { rows?: WebDevice[] }) {
  const ordinaryRows = rows?.filter(ordinary)
  const top = ordinaryRows?.filter(d => (d.traffic?.total ?? 0) > 0).sort((a, b) => b.traffic!.total! - a.traffic!.total!).slice(0, 5)
  return <Panel title="终端排行 · 近 24 小时" action={<a href="/devices">设备管理 →</a>}>
    {top?.length ? top.map(d => <div className="fw-rank" key={d.id}><span><DeviceIcon type={d.device_type} />{deviceLabel(d)}</span><meter min="0" max={top[0].traffic!.total} value={d.traffic!.total!} /><b>{bytes(d.traffic?.total)}</b></div>) : <Empty>暂无已归因的有效流量记录</Empty>}
  </Panel>
}

function Connections({ rows = [], state, reason }: { rows?: WebConnection[]; state?: string; reason?: string }) {
  const [search, setSearch] = useState('')
  const [protocol, setProtocol] = useState('')
  const [route, setRoute] = useState('')
  const [source, setSource] = useState('')
  if (state === 'gateway_stopped' || state === 'unavailable') {
    return <Empty>{reason || (state === 'gateway_stopped' ? 'Mihomo 数据面未运行，无活跃连接采样。' : '活跃连接暂不可用。')}</Empty>
  }
  const matches = rows.filter(c => (!source || c.source_ip === source) && (!route || (c.route || 'UNKNOWN') === route) && (!protocol || protocol === c.protocol) && [c.device_name, c.destination, c.address, c.source_ip, c.rule].join(' ').toLowerCase().includes(search.toLowerCase()))
  return <>
    <div className="fw-tools">
      <input type="search" placeholder="域名、IP 或规则" aria-label="搜索连接" value={search} onChange={e => setSearch(e.target.value)} />
      <select aria-label="原始客户端" value={source} onChange={e => setSource(e.target.value)}><option value="">全部客户端</option>{[...new Set(rows.map(c => c.source_ip).filter(Boolean))].map(ip => <option key={ip}>{ip}</option>)}</select>
      <select aria-label="协议" value={protocol} onChange={e => setProtocol(e.target.value)}><option value="">全部协议</option>{[...new Set(rows.map(c => c.protocol).filter(Boolean))].map(p => <option key={p}>{p}</option>)}</select>
      <select aria-label="出站路径" value={route} onChange={e => setRoute(e.target.value)}><option value="">全部出口</option><option value="DIRECT">直连</option><option value="VPN">VPN</option><option value="UNKNOWN">未归类</option></select>
      <small>活跃快照 {matches.length} / {rows.length}</small>
    </div>
    {matches.length ? <div className="fw-table-wrap fw-conns"><table><thead><tr>{['源 IP', '目的地址', '协议', '规则', '出口', '持续时间', '下载', '上传'].map(h => <th key={h}>{h}</th>)}</tr></thead>
      <tbody>{matches.map((c, i) => <tr key={c.id || i}><td>{c.device_name ? <><DeviceIcon type={c.device_type} />{c.device_name}<small>{c.source_ip}</small></> : c.source_ip}</td><td>{redact(c.destination || missing)}<small>{c.address}</small></td><td>{c.protocol || missing}</td><td>{redact(c.rule || missing)}</td><td>{routeLabel(c.route)}<small>{redact(c.provider || c.chains?.join(' → ') || '')}</small></td><td>{elapsed(c.start)}</td><td>{bytes(c.download)}</td><td>{bytes(c.upload)}</td></tr>)}</tbody></table></div> : <Empty>当前没有匹配的活跃连接。</Empty>}
  </>
}

export function Overview() {
  const result = useRead(webApi.overview, 4000)
  const data = result.data
  const gateway = data?.gateway
  const stopped = !!gateway?.state && gateway.state !== 'running'
  const lan6 = gateway?.lan_ipv6 ?? data?.lan_ipv6 ?? data?.clients?.find(d => d.role === 'gateway_host')?.ipv6
  const provider = data?.active_provider
  const totalIssues = (data?.error_count ?? 0) + (data?.warning_count ?? data?.warnings?.length ?? 0)
  const diagNotices = data?.diagnostic_notice_count ?? 0
  return <>
    <ReadFeedback error={result.error} loading={!data} retry={result.refresh} />
    <DeploymentPanel overview={result.error ? undefined : data} />
    <div className="fw-overview-grid">
      <Panel title="实时吞吐" action={<a href="/logs">{stopped ? '查看日志 ↗' : `活跃连接 ${result.error ? missing : data?.connections ?? missing} ↗`}</a>}>
        <Sparkline live={data?.live} stale={result.error} stopped={stopped} note={data?.traffic_note} interval={4} />
      </Panel>
      <Panel title="24 小时统计摘要" action={stopped ? <Status tone="neutral">历史记录</Status> : undefined}>
        <div className="fw-tools">今日 {stopped && !data?.today ? '无采样' : bytes(data?.today)}　近 24 小时 {stopped && !data?.traffic_24h?.total ? '无采样' : bytes(data?.traffic_24h?.total)}</div>
        <Distribution totals={data?.traffic_24h} stopped={stopped} />
      </Panel>
    </div>
    <div className="fw-two">
      <Clients rows={data?.clients} />
      <Panel title={<>异常提醒 {totalIssues > 0 && <Status tone="warn">{totalIssues}</Status>}</>} action={<a href="/logs">运行日志 →</a>}>
        {data?.warnings?.length || data?.recent_issues?.length ? (
          <ul className="fw-warnings">
            {(data?.warnings ?? []).slice(0, 3).map((warning, index) => <li key={`w-${index}`}>{redact(warning)}</li>)}
            {(data?.recent_issues ?? []).slice(0, 3).map((issue, index) => <li key={`i-${index}`}>[{chineseState(issue.level)} · {issue.source}] {redact(issue.message)}</li>)}
          </ul>
        ) : <Empty>{data?.healthy === true ? '当前运行正常，无异常提醒。' : data?.healthy === false ? '检测到异常，请查看运行日志。' : '等待状态检查结果。'}</Empty>}
        {diagNotices > 0 && <small className="fw-sub">已忽略 {diagNotices} 条系统无害诊断提示（原始输出仍可在运行日志中查看）。</small>}
      </Panel>
    </div>
    <details className="fw-panel fw-fold">
      <summary>高级网络、质量与资源详情</summary>
      <div className="fw-two" style={{ marginTop: 14 }}>
        <QualityPanel available={!result.error && !!provider?.available} />
        <Panel title="网络与接口详情"><Facts rows={[
          ['运行时间', gateway?.state === 'running' ? elapsed(data?.started_at) : '网关未运行'],
          ['策略模式', chineseState(data?.policy_mode)],
          ['主路由', data?.router],
          ['FlowWatch LAN IPv4', gateway?.lan_ip],
          ['FlowWatch LAN IPv6', Array.isArray(lan6) ? lan6.join('、') : lan6],
          ['上游 IPv6', data?.upstream_ipv6 ?? data?.clients?.find(d => d.role === 'main_router')?.ipv6?.join('、')],
          ['IPv6 策略状态', data?.ipv6_status_report?.label ?? data?.ipv6_policy ?? chineseState(data?.ipv6_mode ?? gateway?.ipv6_mode)],
          ['IPv6 说明', data?.ipv6_status_report?.summary],
          ['LAN 接口', gateway?.interface],
          ['当前 TUN', data?.tun?.interface ?? '未确认'],
          ['DNS 状态', chineseState(data?.dns?.state)],
          ['上游 DNS', data?.dns?.upstream],
        ]} /></Panel>
      </div>
      <div className="fw-two">
        <Panel title="FlowWatch 进程资源（非主机总负载）"><Facts rows={[
          ['Control 常驻内存', bytes(data?.host?.control_rss)],
          ['Mihomo 常驻内存', data?.mihomo_rss !== undefined ? bytes(data.mihomo_rss) : (stopped ? '未运行' : missing)],
          ['后台服务', data?.background_services && `${chineseState(data.background_services.helper)} / ${chineseState(data.background_services.control)}`],
        ]} /></Panel>
        <Panel title="主机资源"><Facts rows={[
          ['主机 CPU', data?.host?.cpu_percent === undefined ? missing : `${data.host.cpu_percent.toFixed(1)}%`],
          ['主机内存', `${bytes(data?.host?.memory_used_bytes)} / ${bytes(data?.host?.memory_total_bytes)}`],
          ['系统盘可用', bytes(data?.host?.disk_free)],
        ]} /></Panel>
      </div>
      <p className="fw-sub">吞吐来自网关逻辑会话账本（Mihomo），不含绕过网关的直连主路由或内核直接转发流量。</p>
    </details>
  </>
}

const roleLabels: Partial<Record<NonNullable<WebDevice['role']>, string>> = {
  gateway_host: '本机 · 网关主机', main_router: '主路由', mesh_node: 'Mesh 节点', infrastructure: '网络基础设施',
}
function ordinary(d: WebDevice) {
  return d.policy_source !== 'PROTECTED' && !d.protected && (!d.role || d.role === 'client')
}
function isProtectedRole(d: WebDevice) {
  return !ordinary(d) || d.identity_group === 'identity_pending' || d.identity_group === 'protected' || d.enrollment_state === 'unknown'
}
function eligible(d: WebDevice, mutable = true) {
  return !!(mutable && !isProtectedRole(d) && d.id && d.ip && d.mac && d.presence !== 'offline' && d.identity_group !== 'history')
}
function deviceEffectiveLabel(d: WebDevice) {
  if (d.role === 'gateway_host') return '本机'
  if (d.role && roleLabels[d.role]) return '受保护'
  if (d.role === 'identity_conflict') return '身份待核验'
  switch (d.effective_state || d.enrollment_state) {
    case 'failed': return '失败'
    case 'pending_dhcp': return '待 DHCP 续租'
    case 'pending_traffic': return '待首次流量'
    case 'pending_apply':
    case 'pending': return '待应用生效'
    case 'smart_split':
    case 'enrolled_smart_split': return '智能分流'
    case 'direct':
    case 'enrolled_direct_only': return '正常直连'
    case 'unmanaged':
    case 'not_enrolled': return '未接管'
    case 'enrolled': return d.proxy_enabled ? '智能分流' : '正常直连'
    default: return '未核验'
  }
}
function policySourceLabel(source?: string) {
  switch (source) {
    case 'MANUAL_DIRECT': return '手动直连例外'
    case 'MANUAL_SMART_SPLIT': return '手动智能分流'
    case 'DEFAULT_SMART_SPLIT': return '默认智能分流'
    case 'PROTECTED': return '受保护'
    default: return ''
  }
}
function DeviceStatus({ device }: { device: WebDevice }) {
  const status = deviceEffectiveLabel(device)
  const pending = status.startsWith('待')
  const pref = device.policy_preference === 'smart_split' || (device.policy_preference === undefined && pending && device.proxy_enabled === true)
    ? '偏好：智能分流'
    : device.policy_preference === 'direct' || (device.policy_preference === undefined && pending && device.proxy_enabled === false)
      ? '偏好：正常直连'
      : ''
  const srcLabel = policySourceLabel(device.policy_source)
  return <><Status tone={pending ? 'warn' : status === '智能分流' ? 'ok' : 'neutral'}>{status}</Status>
    {device.pending_reason && <small>{{ offline: '设备当前离线', identity_conflict: '历史 MAC 记录（未自动合并），请核验身份', awaiting_dhcp_lease: '等待 DHCP 续租', awaiting_first_gateway_traffic: '等待首次网关流量' }[device.pending_reason]}</small>}
    {srcLabel && device.role !== 'identity_conflict' && !device.protected && <small>{srcLabel}</small>}
    {pending && pref && <small>{pref}</small>}</>
}
function batchSummary(res: BatchProxyResult) {
  const lines = [`已生效 ${res.effective} 台 ｜ 等待生效 ${res.pending} 台 ｜ 失败 ${res.failed} 台`]
  if (res.aborted) lines.push(`未执行 ${res.not_executed ?? 0} 台（需要恢复策略）`)
  if (res.failed) {
    for (const item of res.results ?? []) {
      const st = item.result_state ?? item.status
      if (st === 'failed' || (!st && (item.error || item.reason))) {
        lines.push(`${item.name || item.id}：${item.error || item.reason || '原因未知'}`)
      }
    }
  }
  return lines.join(' ｜ ')
}
const deviceTypes: Record<string, string> = { phone: '手机', tablet: '平板电脑', computer: '电脑', tv: '电视', speaker: '音箱', appliance: '家电', console: '游戏机' }

function DeviceIcon({ type = '' }: { type?: string }) {
  const path = /phone|mobile|手机/i.test(type) ? 'M6 2H18V22H6Z M11 19H13'
    : /tablet|ipad|平板/i.test(type) ? 'M4 2H20V22H4Z M11 19H13'
    : /laptop|book|笔记本/i.test(type) ? 'M4 4H20V16H4Z M2 19H22'
    : /tv|电视/i.test(type) ? 'M2 5H22V18H2Z M6 21L8 18 M18 21L16 18'
    : /speaker|音箱/i.test(type) ? 'M5 2H19V22H5Z M12 5V7 M12 10a4 4 0 1 0 0 8a4 4 0 1 0 0-8'
    : /router|network|路由|网关/i.test(type) ? 'M2 13H22V20H2Z M5 13V4 M19 13V4 M6 16H7 M10 16H11'
    : /desktop|computer|mac|pc|电脑/i.test(type) ? 'M2 3H22V17H2Z M12 17V21 M7 21H17'
    : 'M4 4H20V20H4Z M8 8H16V16H8Z'
  return <svg aria-hidden="true" width="1.1em" height="1.1em" viewBox="0 0 24 24" style={{ verticalAlign: 'middle', marginRight: 5 }} fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round"><path d={path} /></svg>
}

function deviceLabel(device: WebDevice) { return device.alias || device.name || device.ip || device.mac || '未知设备' }
const presence = (d: WebDevice) => d.presence === 'online' ? '在线' : d.presence === 'offline' ? '离线' : '在线状态未确认'
const confirmed = (d: WebDevice) => !!d.id && !d.protected && ['enrolled', 'enrolled_smart_split', 'enrolled_direct_only'].includes(d.enrollment_state || '')

function ipv6Type(ip: string) {
  if (/^f[cd]/i.test(ip)) return 'ULA'
  if (/^fe[89ab]/i.test(ip)) return 'Link-Local'
  return /^[23][a-f0-9]{3}:/i.test(ip) ? 'Global' : '其他'
}

function DeviceDetail({ device: d, close, controls, save, pending, feedback }: { device: WebDevice; close: () => void; controls: ReactNode; save: (name: string) => void; pending: boolean; feedback: ReactNode }) {
  const isProtected = isProtectedRole(d)
  const logs = useRead(isProtected ? async () => ({} as WebLogs) : webApi.logs, isProtected ? 0 : 6000)
  useEffect(() => { const key = (e: KeyboardEvent) => { if (e.key === 'Escape') close() }; window.addEventListener('keydown', key); return () => window.removeEventListener('keydown', key) }, [close])
  return <div className="fw-overlay" onClick={close}><aside role="dialog" aria-label="设备详情" className="fw-drawer" onClick={e => e.stopPropagation()}>
    <Panel title={<><DeviceIcon type={d.device_type} />{deviceLabel(d)}</>} action={<button autoFocus onClick={close}>关闭详情</button>}>
      <Facts rows={[
        ['设备类型', d.device_type && (deviceTypes[d.device_type] || d.device_type)],
        ['厂商', d.vendor],
        ['识别名称', d.name],
        ['名称来源', d.name_source === 'mdns' ? 'Bonjour' : d.name_source],
        ['IPv4', d.ip || missing],
        ['MAC 地址', d.mac || missing],
        ['IPv6', d.ipv6?.length ? d.ipv6.map(ip => <div key={ip}><span>{ip}</span> · {ipv6Type(ip)}</div>) : '未观测到地址'],
        ['IPv6 状态', d.ipv6_status || (d.ipv6?.length ? '已观测到地址' : '未观测到地址')],
        ['最近出现', d.last_seen ? new Date(d.last_seen).toLocaleString('zh-CN') : missing],
        ['在线状态', presence(d)],
        ['策略来源', policySourceLabel(d.policy_source) || missing],
        ['策略状态', <DeviceStatus device={d} />],
      ]} />
      {d.role === 'gateway_host' && d.interfaces?.map(nic =>
        <section key={nic.interface}>
          <h4>{nic.label ? `${nic.label} · ${nic.interface}` : nic.interface}</h4>
          <Facts rows={[['IPv4', nic.ipv4], ['MAC', nic.mac], ['IPv6', nic.ipv6?.join('、')]]} />
        </section>)}
      <div className="fw-tools">{controls && controls !== missing ? controls : null}
        {d.mac && <form key={d.alias || ''} onSubmit={e => { e.preventDefault(); save(String(new FormData(e.currentTarget).get('alias') || '')) }}>
          <input aria-label="设备别名" name="alias" placeholder="设置别名（不影响保护身份）" defaultValue={d.alias} maxLength={48} />
          <button disabled={pending}>保存别名</button>
          {d.alias && <button type="button" disabled={pending} onClick={() => save('')}>清除别名</button>}
        </form>}
      </div>
      {feedback}
    </Panel>
    {!isProtected && <>
      <Panel title="实时速率 · 本次查看"><Sparkline live={d.live} interval={5} /></Panel>
      <Panel title="近 24 小时">
        {d.hourly?.length ? <><div className="fw-bars" role="img" aria-label="按小时统计的设备流量">{d.hourly.map((value, i) =>
          <i key={i} title={(23 - i) + ' 小时前 · ' + bytes(value ?? undefined)} style={{ height: value === null ? 0 : Math.max(2, 100 * value / Math.max(1, ...d.hourly!.map(x => x ?? 0))) + '%' }} />
        )}</div><small>23 小时前 → 本小时 · 空白表示无采样</small></> : <Empty>暂无小时记录</Empty>}
        <Facts rows={routes.map(k => { const parts = d.parts?.filter(p => p.egress_type === k.toUpperCase()); return [routeLabel(k), parts?.length ? bytes(parts.reduce((a, p) => a + p.download_bytes + p.upload_bytes, 0)) : missing] })} />
      </Panel>
      <Panel title="当前连接">
        {logs.error ? <Empty>连接读取失败</Empty> : <Connections state={logs.data?.active_connections_state} reason={logs.data?.active_connections_reason} rows={logs.data?.connections?.filter(c => !!d.ip && c.source_ip === d.ip && (!c.device_id || c.device_id === d.id))} />}
      </Panel>
    </>}
  </aside></div>
}

export function Devices() {
  const result = useRead(webApi.devices, 6000)
  const action = useAction(result.refresh)
  const rows = result.data?.devices ?? []
  const mutable = result.data?.policy_mutable !== false
  const blockedReason = result.data?.policy_blocked_reason

  const [tab, setTab] = useState<'current' | 'history' | 'identity_pending' | 'protected' | 'all'>('current')
  const [query, setQuery] = useState('')
  const [order, setOrder] = useState('默认排序')
  const [editing, setEditing] = useState<string>()

  const [detail, setDetail] = useState<string>()
  const [selected, setSelected] = useState<string[]>([])

  function rename(id: string, alias: string) {
    void action.run(async () => {
      await webApi.alias(id, alias.trim())
      setEditing(undefined)
    }, '别名已保存')
  }

  const groupOf = (d: WebDevice) => d.identity_group || (
    d.role === 'identity_conflict' ? 'identity_pending'
      : isProtectedRole(d) ? 'protected'
      : d.presence === 'offline' ? 'history'
      : 'current'
  )

  const current = rows.find(d => d.id && d.id === detail)
  const counts = result.data?.counts ?? {
    total_records: rows.length,
    discovered: rows.filter(ordinary).length,
    current_clients: rows.filter(d => groupOf(d) === 'current').length,
    online_confirmed: rows.filter(d => ordinary(d) && d.presence === 'online').length,
    history_offline: rows.filter(d => groupOf(d) === 'history').length,
    identity_pending: rows.filter(d => groupOf(d) === 'identity_pending').length,
    protected_count: rows.filter(d => groupOf(d) === 'protected').length,
    manageable: rows.filter(d => eligible(d, true)).length,
    enrolled: rows.filter(confirmed).length,
    pending: rows.filter(d => ordinary(d) && d.enrollment_state === 'pending').length,
  }

  const visible = rows.filter(d => {
    if (tab !== 'all' && groupOf(d) !== tab) return false
    return [d.name, d.alias, d.vendor, d.device_type, d.mac, d.ip, ...(d.ipv6 || [])].join(' ').toLowerCase().includes(query.toLowerCase())
  })
  if (order === '名称') visible.sort((a, b) => deviceLabel(a).localeCompare(deviceLabel(b)))
  if (order === 'IPv4') visible.sort((a, b) => (a.ip || '').localeCompare(b.ip || '', undefined, { numeric: true }))
  if (order === '用量') visible.sort((a, b) => (b.traffic?.total ?? -1) - (a.traffic?.total ?? -1))

  const manageable = rows.filter(d => eligible(d, mutable))
  const selectable = visible.filter(d => eligible(d, mutable))
  const chosen = selectable.filter(d => selected.includes(d.id!))

  function executeBatch(batchOp: 'sel_on' | 'sel_off' | 'all_on' | 'all_off') {
    const all = batchOp === 'all_on' || batchOp === 'all_off'
    const enabled = batchOp === 'sel_on' || batchOp === 'all_on'
    const resetsSelected = batchOp === 'sel_on' && chosen.some(d => d.policy_source === 'MANUAL_DIRECT')
    if (all && enabled && !window.confirm('全部开启将重置所有手动直连（DIRECT）例外，恢复默认智能分流。确认继续？')) return
    if (resetsSelected && !window.confirm('所选设备包含手动直连（DIRECT）例外，确认重新开启智能分流？')) return
    void action.run(() => webApi.batchProxy({
      ...(((all && enabled) || resetsSelected) && { reset_exceptions: true }),
      enabled, all, device_ids: all ? undefined : chosen.map(d => d.id!),
    }), batchSummary)
  }

  function toggle(d: WebDevice) {
    if (!eligible(d)) return missing
    const checked = d.policy_source ? d.policy_source !== 'MANUAL_DIRECT'
      : d.policy_preference === 'direct' ? false : d.policy_preference === 'smart_split' || result.data?.default_policy === 'DEFAULT_SMART_SPLIT' || (d.proxy_enabled ?? true)
    const enabled = !checked
    return <button role="switch" className="fw-switch" aria-label={deviceLabel(d) + ' 智能分流'}
      aria-checked={checked} disabled={action.pending || result.error || !mutable}
      title={!mutable ? blockedReason || '当前状态不允许修改分流' : undefined}
      onClick={() => void action.run(async () => {
        const res = await webApi.proxy(d.id!, enabled, { ip: d.ip, mac: d.mac, name: d.name })
        if (!res.ok) throw new Error('Proxy update failed')
        return res
      }, res => (res.result_state ? res.result_state === 'pending' : !confirmed(d))
        ? '分流偏好已保存，等待生效'
        : res.enabled ? '智能分流已开启' : '已切换为正常直连')}>
      <i aria-hidden />{checked ? '开' : '直连'}
    </button>
  }

  const disabled = action.pending || result.error || !mutable
  const clients = rows.filter(d => ordinary(d) && groupOf(d) === 'current')
  const summary = [
    ['在线设备', counts.online_confirmed],
    ['智能分流', counts.smart_split ?? clients.filter(d => deviceEffectiveLabel(d) === '智能分流').length],
    ['手动直连', counts.manual_direct ?? clients.filter(d => d.policy_source === 'MANUAL_DIRECT').length],
    ['等待联网', counts.awaiting_network ?? counts.pending],
    ['异常', counts.failed ?? clients.filter(d => deviceEffectiveLabel(d) === '失败').length],
  ]

  return <>
    <ReadFeedback error={result.error} loading={!result.data} retry={result.refresh} />
    {!mutable && blockedReason && <div className="fw-notice warn" role="status">{blockedReason}</div>}
    {!current && action.feedback}
    <Panel title="局域网设备">
      <div className="fw-hero-metrics" aria-live="polite">
        {summary.map(([title, count]) => <div key={title}><span>{title}</span><strong>{result.data ? count ?? missing : missing}</strong></div>)}
      </div>
      <div className="fw-tabs" role="tablist" aria-label="设备分组">
        {([
          ['current', `当前设备 (${counts.current_clients ?? 0})`],
          ['history', `历史与离线 (${counts.history_offline ?? 0})`],
          ['identity_pending', `身份待核验 (${counts.identity_pending ?? 0})`],
          ['protected', `受保护 (${counts.protected_count ?? 0})`],
          ['all', `全部 (${counts.total_records ?? rows.length})`],
        ] as const).map(([key, text]) => (
          <button key={key} role="tab" aria-selected={tab === key} onClick={() => setTab(key)}>{text}</button>
        ))}
      </div>
      <div className="fw-tools">
        <input type="search" placeholder="搜索名称、IP 或 MAC" aria-label="搜索设备" value={query} onChange={e => setQuery(e.target.value)} />
        <select aria-label="排序" value={order} onChange={e => setOrder(e.target.value)}>{['默认排序', '名称', 'IPv4', '用量'].map(k => <option key={k}>{k}</option>)}</select>
        <button onClick={result.refresh}>刷新</button>
        <details className="fw-batch">
          <summary>批量操作</summary>
          <div>
            <button disabled={disabled || !chosen.length} onClick={() => executeBatch('sel_on')}>开启所选</button>
            <button disabled={disabled || !chosen.length} onClick={() => executeBatch('sel_off')}>关闭所选</button>
            <button disabled={disabled || !manageable.length} onClick={() => executeBatch('all_on')}>全部开启</button>
            <button disabled={disabled || !manageable.length} onClick={() => executeBatch('all_off')}>全部关闭</button>
          </div>
        </details>
      </div>
      {visible.length ? <div className="fw-table-wrap"><table className="fw-devices"><thead><tr>
        <th><input type="checkbox" aria-label="全选当前结果" disabled={!selectable.length} checked={!!chosen.length && chosen.length === selectable.length} onChange={e => setSelected(e.target.checked ? selectable.map(d => d.id!) : [])} /></th>
        {['设备名称', 'IP 地址', '设备状态', '智能分流', '实时速率', '24h 总计'].map(h => <th key={h}>{h}</th>)}</tr></thead>
        <tbody>{visible.map(d => <tr key={d.id || d.ip}>
          <td>{eligible(d, mutable) && <input type="checkbox" aria-label={'选择 ' + deviceLabel(d)} checked={selected.includes(d.id!)} onChange={e => setSelected(e.target.checked ? [...selected, d.id!] : selected.filter(id => id !== d.id))} />}</td>
          <th scope="row">{editing && editing === d.id && ordinary(d) ?
            <form className="fw-rename" onSubmit={e => { e.preventDefault(); rename(editing, String(new FormData(e.currentTarget).get('alias') ?? '')) }}>
              <input autoFocus aria-label="新设备名称" name="alias" maxLength={48} defaultValue={d.alias || d.name} />
              <button disabled={action.pending}>保存</button>
              <button type="button" disabled={action.pending} onClick={() => setEditing(undefined)}>取消</button>
              {d.alias && <button type="button" disabled={action.pending} onClick={() => rename(editing, '')}>恢复自动名称</button>}
            </form> : <>
              <button className="fw-link" disabled={!d.id} onClick={() => setDetail(d.id)}><DeviceIcon type={d.device_type} />{deviceLabel(d)}</button>
              {d.same_name_count && d.same_name_count > 1 && <span className="fw-chip" title="存在同名设备，已按 MAC 严格区分">同名 ×{d.same_name_count}</span>}
              {ordinary(d) && d.id && d.mac && <button className="fw-edit" aria-label={'编辑设备名称 ' + deviceLabel(d)} disabled={action.pending} onClick={() => setEditing(d.id)}>✎</button>}
            </>}
            <small>{d.role && roleLabels[d.role] ? roleLabels[d.role] : presence(d)}</small>
          </th>
          <td className="fw-mono">{d.ip || missing}</td>
          <td><DeviceStatus device={d} /></td>
          <td>{toggle(d)}</td>
          <td className="fw-mono">{d.live ? `↓ ${rate(d.live.download)} / ↑ ${rate(d.live.upload)}` : missing}</td>
          <td className="fw-mono">{bytes(d.traffic?.total)}</td>
        </tr>)}</tbody></table></div> : <Empty>当前分组下没有符合条件的设备。</Empty>}
    </Panel>
    {current && <DeviceDetail key={current.id} device={current} close={() => setDetail(undefined)} controls={<>{toggle(current)}{mutable && current.id && !isProtectedRole(current) && (current.policy_source === 'MANUAL_SMART_SPLIT' || current.policy_source === 'MANUAL_DIRECT') && <button disabled={action.pending} onClick={() => void action.run(() => webApi.resetPolicy(current.id!), '已恢复为默认智能分流策略')}>恢复默认策略</button>}</>} pending={action.pending} feedback={action.feedback} save={name => rename(current.id!, name)} />}
  </>
}

function TrafficTable({ subjects, title, column, window, stopped }: { subjects?: TrafficSubject[]; title: string; column: string; window: TrafficWindow; stopped?: boolean }) {
  const rowTotal = (subject: TrafficSubject) => {
    const live = window === 'live'
    const download = live ? subject.download_rate ?? subject.download : subject.download_24h ?? subject.download
    const upload = live ? subject.upload_rate ?? subject.upload : subject.upload_24h ?? subject.upload
    return sum({ total: subject.total, download, upload })
  }
  const active = (subjects ?? []).filter(s => rowTotal(s) !== 0)
  const zero = (subjects ?? []).filter(s => rowTotal(s) === 0)
  const renderRows = (list: TrafficSubject[]) => list.map((subject, index) => {
    const live = window === 'live'
    const download = live ? subject.download_rate ?? subject.download : subject.download_24h ?? subject.download
    const upload = live ? subject.upload_rate ?? subject.upload : subject.upload_24h ?? subject.upload
    const format = live ? rate : bytes
    return <tr key={subject.id || subject.device_id || `${subject.ip || subject.app_name || ''}-${index}`}>
      <th scope="row">{subject.mac && <DeviceIcon type={subject.device_type} />}{subject.app_name || subject.display_name || subject.name || subject.host || subject.ip || '未归因'}
        {subject.host && subject.app_name && <small>{subject.host}</small>}</th>
      <td>{format(download)}</td><td>{format(upload)}</td>
      <td>{format(sum({ total: subject.total, download, upload }))}</td>
    </tr>
  })
  return <Panel title={title}>
    {active.length ? (
      <div className="fw-table-wrap"><table className="fw-traffic-table">
        <thead><tr><th scope="col">{column}</th>{['下载', '上传', '总计'].map(text => <th scope="col" key={text}>{text}</th>)}</tr></thead>
        <tbody>{renderRows(active)}</tbody>
      </table></div>
    ) : <Empty>{stopped ? '网关未运行，当前无实时采样。' : '当前时段暂无有效用量记录。'}</Empty>}
    {zero.length > 0 && (
      <details className="fw-fold">
        <summary>折叠的零用量记录（{zero.length} 条）</summary>
        <div className="fw-table-wrap"><table className="fw-traffic-table"><tbody>{renderRows(zero)}</tbody></table></div>
      </details>
    )}
  </Panel>
}

const liveTraffic = () => webApi.traffic('live')
const dailyTraffic = () => webApi.traffic('24h')
export function Traffic() {
  const [window, setWindow] = useState<TrafficWindow>('24h')
  const live = useRead(liveTraffic, 4000)
  const daily = useRead(dailyTraffic, 10000)
  const snapshot = window === 'live' ? live.data : daily.data
  const period = window === 'live' ? '实时' : '24 小时'
  const stopped = live.data?.measurement_state === 'stopped' || live.data?.gateway_state === 'stopped'
  return <>
    <ReadFeedback error={live.error || daily.error} loading={!live.data && !daily.data} retry={() => { live.refresh(); daily.refresh() }} />
    {stopped && <div className="fw-notice warn" role="status">网关未运行，当前无采样；以下仅保留历史记录（不代表实际家庭总流量为零）。</div>}
    <div className="fw-overview-grid">
      <Panel title="实时速率"><Sparkline live={live.data?.totals} stale={live.error} stopped={stopped} note={live.data?.missing_note} interval={4} /></Panel>
      <Panel title="24 小时出口分布" action={<small>{daily.data?.historical ? '历史记录 · ' : ''}今日 {bytes(daily.data?.today)}</small>}>
        <Distribution totals={daily.data?.totals} stopped={stopped} />
      </Panel>
    </div>
    <div className="fw-notice">
      {[...new Set([daily.data?.coverage_scope, daily.data?.coverage_note, live.data?.coverage_note].filter(Boolean))].map(note => <div key={note}>{redact(note!)}</div>)}
      {daily.data?.unattributed_bytes !== undefined && <div>未归因流量：{bytes(daily.data.unattributed_bytes)}</div>}
      {daily.data?.sampled_at && <small>数据来源：{daily.data.data_source || 'DeviceTrafficLedger'} · 统计时间 {new Date(daily.data.sampled_at).toLocaleString('zh-CN')}</small>}
    </div>
    <div className="fw-period" role="group" aria-label="流量明细时段">
      <button aria-pressed={window === '24h'} onClick={() => setWindow('24h')}>24 小时</button>
      <button aria-pressed={window === 'live'} onClick={() => setWindow('live')}>实时</button>
    </div>
    <TrafficTable title={`设备流量 · ${period}`} column="设备名称" subjects={snapshot?.devices} window={window} stopped={window === 'live' && stopped} />
    <TrafficTable title={`主机／应用流量 · ${period}`} column="应用名称" subjects={snapshot?.host_apps} window={window} stopped={window === 'live' && stopped} />
  </>
}

function providerKind(kind?: string) {
  if (!kind) return missing
  return ({ socks5: 'SOCKS5', http: 'HTTP', tun: 'macOS VPN TUN', macos_vpn_tun: 'macOS VPN TUN' } as Record<string, string>)[kind.toLowerCase()] ?? kind
}

export function Providers() {
  const result = useRead(webApi.providers, 8000)
  const action = useAction(result.refresh)
  const data = result.data
  const providers = data?.providers ?? []
  const configuredId = data?.configured_provider_id ?? data?.active_provider_id
  const configured = providers.find(p => p.id === configuredId)
  const effectiveId = data?.effective_provider_id
  const effective = data?.effective_provider ?? providers.find(p => p.id === effectiveId)
  const checkedAt = effective?.last_checked_at || effective?.verified_at || data?.last_health_check_at
  const externalTun = providers.find(p => p.kind?.toLowerCase() === 'tun' && p.available && p.tun?.verification_status === 'VERIFIED_EGRESS')?.tun
  const tun = data?.tun
  const verifiedInterface = tun?.active && (tun.verified || tun.verification_status === 'VERIFIED_EGRESS')
    ? tun.interface ?? '已验证'
    : externalTun?.interface
  const selectable = providers.filter(p => p.kind?.toLowerCase() !== 'tun' || p.tun?.verification_status === 'VERIFIED_EGRESS')
  return <>
    <ReadFeedback error={result.error} loading={!data} retry={result.refresh} />
    {action.feedback}
    <Panel title="VPN 服务与出口状态" action={<button onClick={() => void action.run(webApi.refreshProviders)} disabled={action.pending || !data}>刷新服务</button>}>
      <Facts rows={[
        ['配置选择', configuredId ? ((configured?.name || configured?.kind || 'VPN 服务') + ' · ' + providerKind(configured?.kind)) : '自动选择'],
        ['实际生效出口', effective ? `${effective.name || effective.kind || 'VPN 服务'} · ${providerKind(effective.kind)}` : (data?.gateway_state === 'stopped' ? '网关未运行（无生效出口）' : '未生效')],
        ['出口状态', chineseState(effective?.state)],
        ['出口 IP', effective?.exit_ip],
        ['地区', effective?.exit_region || effective?.region],
        ['分流策略', data?.policy_mode],
        ['IPv6 状态', data?.ipv6_status_report?.label || data?.ipv6_policy],
        ['UDP 中继', data?.udp_status === 'verified' ? '已验证' : data?.udp_status === 'unsupported' ? '不支持' : data?.udp_status === 'probe_failed' ? '检测失败' : missing],
        ['外部 VPN TUN', verifiedInterface ? `已验证（${verifiedInterface}）` : '未验证（不可作为可用出口）'],
        ['最后健康检测', checkedAt ? new Date(checkedAt).toLocaleString('zh-CN') : '尚未检测'],
      ]} />
      {selectable.length > 0 && (
        <div className="fw-provider-select"><label>切换出口协议 <select value={configuredId ?? ''} disabled={action.pending} onChange={event => {
          const id = event.target.value
          if (id) void action.run(() => webApi.selectProvider(id), '已验证并切换出口协议。')
        }}><option value="" disabled>选择可用服务与协议</option>
          {selectable.map(provider => <option key={provider.id} value={provider.id}>
            {`${provider.name || provider.kind || 'VPN 服务'} · ${provider.protocol_label || providerKind(provider.kind)}${provider.available ? '' : '（不可用）'}`}
          </option>)}
        </select></label></div>
      )}
      {data?.services?.length ? (
        <div className="fw-table-wrap"><table><thead><tr>{['服务', '可选协议', '状态', '能力', '端点／接口'].map(label => <th scope="col" key={label}>{label}</th>)}</tr></thead>
          <tbody>{data.services.map(svc => {
            const first = svc.protocols[0]
            const caps = [...new Set(svc.protocols.flatMap(p => Array.isArray(p.capabilities) ? p.capabilities : Object.entries(p.capabilities ?? {}).filter(([, on]) => on).map(([k]) => k)))]
            return <tr key={svc.service_key}>
              <th scope="row">{svc.name || first?.name || first?.kind || 'VPN 服务'}{svc.active_connection && <small>当前生效</small>}</th>
              <td>{svc.protocols.map(p => `${p.protocol_label || providerKind(p.kind)}${p.id === effectiveId ? '（生效）' : p.id === configuredId ? '（已选）' : ''}`).join(' / ')}</td>
              <td><Status tone={svc.available ? 'ok' : 'neutral'}>{svc.available ? '可用' : chineseState(first?.state)}</Status></td>
              <td>{caps.length ? caps.map(item => <span className="fw-chip" key={item}>{({ IPV4: 'IPv4', IPV6: 'IPv6' } as Record<string, string>)[item.toUpperCase()] ?? item.toUpperCase()}</span>) : missing}</td>
              <td className="fw-mono">{svc.protocols.map(p => {
                const ep = typeof p.endpoint === 'string' ? p.endpoint : p.endpoint?.host && (p.endpoint.port ? `${p.endpoint.host}:${p.endpoint.port}` : p.endpoint.host)
                return ep || p.interface || p.tun?.interface || ''
              }).filter(Boolean).join(' / ') || missing}</td>
            </tr>
          })}</tbody></table></div>
      ) : providers.length ? (
        <div className="fw-table-wrap"><table><thead><tr>{['服务名称', '协议', '状态', '能力', '端点／接口'].map(label => <th scope="col" key={label}>{label}</th>)}</tr></thead>
          <tbody>{providers.map(provider => {
            const capabilities = Array.isArray(provider.capabilities) ? provider.capabilities : Object.entries(provider.capabilities ?? {}).filter(([, enabled]) => enabled).map(([name]) => name)
            const endpoint = typeof provider.endpoint === 'string' ? provider.endpoint : provider.endpoint?.host && (provider.endpoint.port ? `${provider.endpoint.host.includes(':') ? '[' + provider.endpoint.host + ']' : provider.endpoint.host}:${provider.endpoint.port}` : provider.endpoint.host)
            return <tr key={provider.id}><th scope="row">{provider.name || provider.kind || 'VPN 服务'}{provider.id === effectiveId && <small>当前生效</small>}</th>
              <td>{provider.protocol_label || providerKind(provider.kind)}</td><td><Status tone={stateTone(provider.state)}>{chineseState(provider.state)}</Status></td>
              <td>{capabilities.length ? capabilities.map(item => <span className="fw-chip" key={item}>{({ IPV4: 'IPv4', IPV6: 'IPv6' } as Record<string, string>)[item.toUpperCase()] ?? item.toUpperCase()}</span>) : missing}</td>
              <td className="fw-mono">{endpoint || provider.interface || provider.tun?.interface || missing}</td></tr>
          })}</tbody></table></div>
      ) : <Empty>{data ? '尚未发现 VPN 服务。' : '等待 VPN 服务数据。'}</Empty>}
    </Panel>
    <QualityPanel available={!result.error && !!effective?.available} />
    <div className="fw-notice">
      {data?.ipv6_status_report?.summary || data?.ipv6_limitation || 'IPv6 能力边界：主路由管理地址通告，IPv6 分流与出口能力以实际核验为准。'}
    </div>
  </>
}

async function readLogsOnly(): Promise<WebLogs> {
  try {
    return await webApi.logs()
  } catch (error) {
    if (error instanceof RequestError && [404, 405, 501].includes(error.status)) {
      const legacy = await webApi.diagnostics()
      return {
        gateway: legacy?.logs?.gateway,
        control: legacy?.logs?.control,
        mihomo: legacy?.logs?.mihomo,
        helper: legacy?.logs?.helper,
        connections: legacy?.connections?.connections?.map(row => ({
          ...row, source_ip: String(row.metadata?.sourceIP ?? ''), destination: String(row.metadata?.host || row.metadata?.destinationIP || ''),
        })),
        operations: legacy?.operations,
        errors: legacy?.connection_error ? [legacy.connection_error] : [],
      }
    }
    throw error
  }
}

async function exportDiag() {
  const bundle = await webApi.exportDiagnostics()
  const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = 'flowwatch-diagnostics-redacted.json'
  a.click()
  URL.revokeObjectURL(url)
}

export function Logs() {
  const [query, setQuery] = useState('')
  const diagnostics = useAction(() => {})
  const result = useRead(readLogsOnly, 6000)
  const data = result.data
  const [tab, setTab] = useState<'events' | 'connections'>('events')
  const [sourceFilter, setSourceFilter] = useState('')
  const [levelFilter, setLevelFilter] = useState('')
  const entries = (data?.entries ?? []).filter(e => redact(e.message).toLowerCase().includes(query.trim().toLowerCase()) && (!sourceFilter || e.source === sourceFilter) && (!levelFilter || e.level === levelFilter))
  const logGroups = [
    ['Helper 标准输出', data?.helper],
    ['Helper 错误输出', data?.helper_err],
    ['Control 标准输出', data?.control],
    ['Control 错误输出', data?.control_err],
    ['Mihomo 日志', data?.mihomo],
  ] as const
  const sourceLabels: Record<string, string> = { lifecycle: '部署事件', control: 'Control', helper: 'Helper', mihomo: 'Mihomo', gateway: '网关' }
  return <>
    <ReadFeedback error={result.error} loading={!data} retry={result.refresh} />
    {data?.file_errors?.map((err, i) => <div key={`fe-${i}`} className="fw-notice warn" role="alert">{redact(err)}</div>)}
    {data?.errors?.map((error, index) => <div key={index} className="fw-notice warn" role="alert">{redact(error)}</div>)}
    {diagnostics.feedback}
    {data?.diagnostic_notice_count ? <p className="fw-sub">已将 {data.diagnostic_notice_count} 条系统无害诊断提示归类为信息（不计入告警计数，原始输出见下方折叠区）。</p> : null}
    <Panel title="运行日志与活跃连接" action={<div className="fw-action-row"><button onClick={result.refresh}>刷新日志</button>
      <button disabled={diagnostics.pending} onClick={() => void diagnostics.run(exportDiag, '已导出脱敏诊断包。')}>导出脱敏诊断</button></div>}>
      <div className="fw-tabs" role="tablist" aria-label="日志视图">
        <button role="tab" aria-selected={tab === 'events'} onClick={() => setTab('events')}>事件与日志</button>
        <button role="tab" aria-selected={tab === 'connections'} onClick={() => setTab('connections')}>活跃连接{data?.active_connections_state === 'ok' ? `（${data.connections?.length ?? 0}）` : ''}</button>
      </div>
      {tab === 'connections' ? (
        result.error ? <Empty>无法获取最新连接。</Empty> : <Connections rows={data?.connections} state={data?.active_connections_state} reason={data?.active_connections_reason} />
      ) : <>
        <div className="fw-tools">
          <input type="search" aria-label="搜索事件" placeholder="搜索事件" value={query} onChange={e => setQuery(e.target.value)} />
          <select aria-label="日志来源" value={sourceFilter} onChange={e => setSourceFilter(e.target.value)}>
            <option value="">全部来源</option>
            <option value="lifecycle">部署事件</option>
            <option value="helper">Helper</option>
            <option value="control">Control</option>
            <option value="mihomo">Mihomo</option>
          </select>
          <select aria-label="日志级别" value={levelFilter} onChange={e => setLevelFilter(e.target.value)}>
            <option value="">全部级别</option>
            <option value="error">错误</option>
            <option value="warn">警告</option>
            <option value="info">信息</option>
          </select>
        </div>
        {entries.length ? (
          <ul className="fw-events">{entries.map((entry, idx) => (
            <li key={`${entry.source}-${entry.operation_id}-${idx}`}>
              <Status tone={entry.level === 'error' || entry.level === 'warn' ? 'warn' : 'neutral'}>{chineseState(entry.level)}</Status>
              <span className="fw-mono fw-sub">{entry.timestamp ? new Date(entry.timestamp).toLocaleString('zh-CN') : '无时间戳'}</span>
              <span className="fw-chip">{sourceLabels[entry.source] || entry.source}{entry.stream === 'stderr' ? ' · 错误流' : ''}</span>
              {entry.operation_id && <span className="fw-mono fw-sub">#{entry.operation_id.slice(0, 12)}</span>}
              <span>{redact(entry.message)}</span>
              {entry.result && <small>{chineseState(entry.result)}</small>}
            </li>
          ))}</ul>
        ) : !query && !sourceFilter && !levelFilter && data?.operations?.length ? (
          <ul className="fw-events">{data.operations.map(op => <li key={op.id}>
            <strong>{redact(op.kind)}</strong><span>{chineseState(op.state)}</span>{op.error && <span>{redact(op.error)}</span>}
          </li>)}</ul>
        ) : <Empty>暂无符合筛选条件的日志或事件。</Empty>}
        <details className="fw-fold">
          <summary>原始日志诊断视图</summary>
          <div className="fw-two" style={{ marginTop: 12 }}>
            {logGroups.map(([title, lines]) => (
              <Panel key={title} title={title}>
                {lines?.length ? <pre tabIndex={0}>{lines.map(redact).join('\n')}</pre> : <Empty>暂无内容。</Empty>}
              </Panel>
            ))}
          </div>
        </details>
      </>}
    </Panel>
  </>
}

export function Settings({ onLogout, dark, setDark }: { onLogout: () => void; dark: boolean; setDark: (dark: boolean) => void }) {
  const [authorize, setAuthorize] = useState(false)
  const result = useRead(webApi.settings, 8000)
  const action = useAction(result.refresh)
  const [copied, setCopied] = useState(false)
  const [showCommit, setShowCommit] = useState(false)
  const data = result.data
  const allowed = data?.allowed_actions ?? {}
  const reasons = data?.disabled_reasons ?? {}
  const controls: Array<[GatewayAction, string]> = [['start', '启动网关'], ['stop', '停止网关'], ['reload', '重载网关']]

  function changeGateway(command: GatewayAction, label: string) {
    if (allowed[command] === false) return
    if (command !== 'start' && !window.confirm(command === 'stop' ? '确认停止网关？' : `确认${label}？已接入设备的连接可能短暂中断。`)) return
    void action.run(async () => {
      const operation = await webApi.gateway(command)
      if (operation?.state === 'failed') throw new Error('Gateway operation failed')
      if (operation?.id && operation.state !== 'succeeded') await waitForOperation(operation.id)
    }, `${label}操作完成。`)
  }

  async function copyCommit() {
    if (!data?.commit) return
    try {
      await navigator.clipboard.writeText(data.commit)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 2000)
    } catch { setShowCommit(true) }
  }



  return <>
    <ReadFeedback error={result.error} loading={!data} retry={result.refresh} />
    {action.feedback}
    <div className="fw-two">
      <Panel title="基础设置"><Facts rows={[
        ['部署状态', data?.deployment_state_label || chineseState(data?.deployment_state)],
        ['网关运行状态', data?.gateway_state_label || chineseState(data?.gateway?.state)],
        ['LAN IPv4', data?.gateway?.lan_ip],
        ['LAN 接口', data?.gateway?.interface],
        ['DNS', chineseState(data?.dns?.state)],
      ]} /></Panel>
      <Panel title="外观">
        <label>主题 <select value={dark ? 'dark' : 'light'} onChange={e => setDark(e.target.value === 'dark')}>
          <option value="light">浅色</option><option value="dark">深色</option>
        </select></label>
      </Panel>
      <Panel title="网络与主路由">
        <Facts rows={[
          ['主路由', data?.router_model || '主路由'],
          ['IP 地址', data?.router_ip],
          ['授权状态', !data ? missing : data.keychain_saved || data.router_auth_mode === 'keychain' ? '已保存钥匙串' : data.router_auth_mode === 'session' ? '已授权（会话）' : '未授权'],
          ['默认策略', data?.default_policy === 'DEFAULT_SMART_SPLIT' ? '智能分流' : data?.default_policy],
        ]} />
        <div className="fw-action-row">
          <button disabled={!data || action.pending} onClick={() => setAuthorize(true)}>重新授权</button>
          <button disabled={!data || action.pending} onClick={() => {
            if (window.confirm('清除主路由会话和钥匙串中保存的密码？')) void action.run(webApi.clearRouterAuth, '已清除主路由授权。')
          }}>清除授权</button>
        </div>
        {authorize && <RouterAuthModal router={data} cancel={() => setAuthorize(false)} resume={() => { setAuthorize(false); result.refresh() }} />}
      </Panel>
      <Panel title="管理员与安全" action={<button disabled={action.pending} onClick={() => void action.run(async () => { await webApi.logout(); onLogout() })}>退出登录</button>}><Facts rows={[

        ['管理员会话', '已登录'],
      ]} /></Panel>
    </div>
    <details className="fw-panel fw-fold">
      <summary>高级维护</summary>
      <div className="fw-two" style={{ marginTop: 12 }}>
        <Panel title="网关控制">
          <div className="fw-action-row">{controls.map(([command, label]) => (
            <button key={command}
              disabled={action.pending || !data || allowed[command] === false}
              title={reasons[command]}
              onClick={() => changeGateway(command, label)}>{label}</button>
          ))}</div>
          {Object.entries(reasons).map(([k, r]) => <p key={k} className="fw-sub">{controls.find(([c]) => c === k)?.[1] || k}不可用：{r}</p>)}
        </Panel>
        <Panel title="后台服务与诊断导出" action={<button disabled={!data} onClick={() => void action.run(exportDiag, '已导出脱敏诊断包。')}>导出脱敏诊断</button>}>
          <Facts rows={[
            ['Helper · LaunchDaemon', chineseState(data?.background_services?.helper)],
            ['Control · LaunchAgent', chineseState(data?.background_services?.control)],
            ['上游 DNS', data?.dns?.upstream],
            ['dns-hijack', data?.dns?.hijack === undefined ? missing : data.dns.hijack ? '启用' : '关闭'],
          ]} />
        </Panel>
      </div>
    </details>
    <Panel title="关于与版本"><Facts rows={[
        ['版本', data?.version],
        ['Commit', data?.commit ? <span className="fw-mono">{data.short_commit || data.commit.slice(0, 7)} <button type="button" onClick={copyCommit}>{copied ? '已复制' : '复制完整 Commit'}</button>{showCommit && <input aria-label="完整 Commit" readOnly value={data.commit} onFocus={e => e.target.select()} />}</span> : missing],
        ['IPv6', data?.ipv6_status_report?.label || data?.ipv6_policy || '地址通告由主路由管理，IPv6 出口以实测为准。'],
    ]} /></Panel>
  </>
}
