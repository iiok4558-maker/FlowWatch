import { useEffect, useMemo, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { formatBytes, formatRate } from '../trafficFormat'
import type { TrafficAmounts, TrafficTotals, WebConnection } from '../types'
import { elapsedDuration, MISSING, redact, sumAmounts, type ThroughputSample, type Tone } from '../state/model'
import { DeviceTypeIcon, Icon } from './icons'

export function fmtBytes(value?: number): string {
  return value === undefined ? MISSING : formatBytes(value)
}

export function fmtRate(value?: number): string {
  return value === undefined ? MISSING : formatRate(value)
}

export function Badge({ children, tone = 'neutral', dot = true }: { children: ReactNode; tone?: Tone; dot?: boolean }) {
  return (
    <span className={`fw-badge fw-badge-${tone}`}>
      {dot && <i className="fw-dot" aria-hidden="true" />}
      {children}
    </span>
  )
}

export function Card({
  title,
  subtitle,
  action,
  className = '',
  children,
}: {
  title?: ReactNode
  subtitle?: ReactNode
  action?: ReactNode
  className?: string
  children?: ReactNode
}) {
  return (
    <section className={`fw-card ${className}`.trim()}>
      {(title || action) && (
        <header className="fw-card-head">
          <div>
            {title && <h2>{title}</h2>}
            {subtitle && <p className="fw-card-sub">{subtitle}</p>}
          </div>
          {action && <div className="fw-card-action">{action}</div>}
        </header>
      )}
      {children}
    </section>
  )
}

export function FactsList({ rows }: { rows: Array<[string, ReactNode]> }) {
  return (
    <dl className="fw-facts">
      {rows.map(([label, value]) => (
        <div key={label}>
          <dt>{label}</dt>
          <dd>{value ?? MISSING}</dd>
        </div>
      ))}
    </dl>
  )
}

export function EmptyState({ title, description, action }: { title: string; description?: string; action?: ReactNode }) {
  return (
    <div className="fw-empty-box">
      <strong>{title}</strong>
      {description && <p>{description}</p>}
      {action}
    </div>
  )
}

export function ReadBanner({
  error,
  loading,
  hasData = false,
  lastUpdatedAt,
  message,
  retry,
}: {
  error?: boolean
  loading?: boolean
  hasData?: boolean
  lastUpdatedAt?: number
  message?: string
  retry: () => void
}) {
  if (error) {
    const timeText = lastUpdatedAt ? `（${new Date(lastUpdatedAt).toLocaleTimeString('zh-CN', { hour12: false })}）` : ''
    const defaultMsg = hasData
      ? `数据更新失败，显示上次成功采样${timeText}。`
      : '暂时无法获取网络状态，请检查网关管理服务后重试。'
    return (
      <div className="fw-banner fw-banner-warn" role="alert">
        <Icon name="alertTriangle" size={16} />
        <span>{message || defaultMsg}</span>
        <button type="button" className="fw-btn fw-btn-sm" onClick={retry}>重试</button>
      </div>
    )
  }
  if (loading && !hasData) {
    return (
      <div className="fw-banner fw-banner-info" role="status">
        <span>正在读取最新运行数据…</span>
      </div>
    )
  }
  return null
}

const ROUTES = ['vpn', 'direct', 'unknown'] as const
export function routeName(route?: string): string {
  switch ((route || '').toUpperCase()) {
    case 'VPN': return 'VPN'
    case 'DIRECT': return 'DIRECT'
    default: return '未知 / 未归类'
  }
}

export function DistributionBar({
  totals,
  unattributedBytes,
  stopped,
  compact,
}: {
  totals?: TrafficTotals
  unattributedBytes?: number
  stopped?: boolean
  compact?: boolean
}) {
  const segments = ROUTES.map(key => ({ key, value: sumAmounts(totals?.[key]) }))
  const measuredTotal = segments.reduce((acc, s) => acc + (s.value ?? 0), 0)
  const effectiveTotal = measuredTotal + (unattributedBytes && unattributedBytes > 0 ? unattributedBytes : 0)

  return (
    <div className={`fw-dist ${compact ? 'compact' : ''}`}>
      <div className="fw-dist-bar" aria-hidden="true">
        {effectiveTotal > 0 ? (
          <>
            {segments.map(({ key, value }) =>
              value && value > 0 ? (
                <span key={key} className={`seg-${key}`} style={{ width: `${(100 * value) / effectiveTotal}%` }} />
              ) : null,
            )}
            {unattributedBytes && unattributedBytes > 0 ? (
              <span className="seg-unattr" style={{ width: `${(100 * unattributedBytes) / effectiveTotal}%` }} />
            ) : null}
          </>
        ) : null}
      </div>
      <dl className="fw-dist-legend">
        {segments.map(({ key, value }) => (
          <div key={key}>
            <dt><i className={`seg-${key}`} aria-hidden="true" />{routeName(key)}</dt>
            <dd className="fw-mono">
              {stopped && !value ? '无采样' : fmtBytes(value)}
              {effectiveTotal > 0 && value !== undefined && (
                <small>{((100 * value) / effectiveTotal).toFixed(1)}%</small>
              )}
            </dd>
          </div>
        ))}
        {unattributedBytes !== undefined && (
          <div>
            <dt><i className="seg-unattr" aria-hidden="true" />未归因 / 绕行未知</dt>
            <dd className="fw-mono">
              {fmtBytes(unattributedBytes)}
              {effectiveTotal > 0 && (
                <small>{((100 * unattributedBytes) / effectiveTotal).toFixed(1)}%</small>
              )}
            </dd>
          </div>
        )}
      </dl>
    </div>
  )
}

export type ChartWindow = '1m' | '5m' | '1h'
const WINDOW_MS: Record<ChartWindow, number> = {
  '1m': 60 * 1000,
  '5m': 5 * 60 * 1000,
  '1h': 60 * 60 * 1000,
}

export function ThroughputChart({
  samples,
  latest,
  stopped,
  stale,
  showWindowSwitch = true,
  windowValue,
  onWindowChange,
  height = 176,
}: {
  samples: ThroughputSample[]
  latest?: TrafficAmounts
  stopped?: boolean
  stale?: boolean
  showWindowSwitch?: boolean
  windowValue?: ChartWindow
  onWindowChange?: (w: ChartWindow) => void
  height?: number
}) {
  const [internalWindow, setInternalWindow] = useState<ChartWindow>('5m')
  const [hoverIdx, setHoverIdx] = useState<number>()
  const range = windowValue ?? internalWindow
  const setRange = onWindowChange ?? setInternalWindow

  const sliced = useMemo(() => {
    if (!samples.length) return []
    const lastTs = samples[samples.length - 1].ts
    const cutoff = lastTs - WINDOW_MS[range]
    return samples.filter(s => s.ts >= cutoff)
  }, [samples, range])

  const peakDownload = Math.max(0, ...sliced.map(s => s.download ?? 0))
  const peakUpload = Math.max(0, ...sliced.map(s => s.upload ?? 0))
  const peak = Math.max(peakDownload, peakUpload)
  const max = Math.max(1024, peak * 1.15)
  const latestWithSplit = [...samples].reverse().find(s => s.directRate !== undefined || s.vpnRate !== undefined)

  const spanSec = sliced.length >= 2 ? Math.max(1, Math.round((sliced[sliced.length - 1].ts - sliced[0].ts) / 1000)) : 0
  const spanLabel = spanSec >= 60 ? `${Math.floor(spanSec / 60)}分${spanSec % 60 ? `${spanSec % 60}秒` : ''}` : `${spanSec}秒`

  if (stopped) {
    return <EmptyState title="网关未运行" description="数据面未启动，当前无实时速率采样。" />
  }

  const width = 640
  const plotH = 146
  const padL = 62
  const padR = 10
  const padT = 10
  const padB = 22
  const innerW = width - padL - padR
  const innerH = plotH - padT - padB
  const startTs = sliced[0]?.ts ?? 0
  const endTs = sliced.length > 1 ? sliced[sliced.length - 1].ts : startTs + 1
  const duration = Math.max(1, endTs - startTs)

  const fmtClock = (ts: number) => new Date(ts).toLocaleTimeString('zh-CN', { hour12: false })
  const xFor = (ts: number) => (sliced.length <= 1 ? padL + innerW : padL + ((ts - startTs) / duration) * innerW)
  const yFor = (val: number) => padT + (1 - Math.max(0, val) / max) * innerH

  function buildPath(key: 'download' | 'upload'): { line: string; area: string; dots: Array<[number, number]> } {
    if (!sliced.length) return { line: '', area: '', dots: [] }
    const pts: Array<[number, number]> = []
    sliced.forEach(s => {
      const val = s[key]
      if (val === undefined) return
      pts.push([Number(xFor(s.ts).toFixed(1)), Number(yFor(val).toFixed(1))])
    })
    if (pts.length === 0) return { line: '', area: '', dots: [] }
    if (pts.length === 1) return { line: '', area: '', dots: pts }
    const line = pts.map(([x, y], i) => `${i === 0 ? 'M' : 'L'}${x},${y}`).join(' ')
    const area = `${line} L${pts[pts.length - 1][0]},${padT + innerH} L${pts[0][0]},${padT + innerH} Z`
    return { line, area, dots: [pts[pts.length - 1]] }
  }

  const down = buildPath('download')
  const up = buildPath('upload')
  const activeSample = hoverIdx !== undefined && sliced[hoverIdx] ? sliced[hoverIdx] : undefined
  const activeX = activeSample ? xFor(activeSample.ts) : undefined
  const xTicks = sliced.length >= 2
    ? [
        [padL, fmtClock(startTs), 'start'],
        [padL + innerW / 2, fmtClock((startTs + endTs) / 2), 'middle'],
        [padL + innerW, fmtClock(endTs), 'end'],
      ] as const
    : sliced.length === 1
      ? [[padL + innerW, fmtClock(startTs), 'end']] as const
      : []

  const handleMove = (e: React.MouseEvent<SVGSVGElement>) => {
    if (!sliced.length) return
    const rect = e.currentTarget.getBoundingClientRect()
    const relX = ((e.clientX - rect.left) / Math.max(1, rect.width)) * width
    let best = 0
    let bestDist = Infinity
    for (let i = 0; i < sliced.length; i++) {
      const dist = Math.abs(xFor(sliced[i].ts) - relX)
      if (dist < bestDist) {
        bestDist = dist
        best = i
      }
    }
    setHoverIdx(best)
  }

  return (
    <div className="fw-chart">
      <div className="fw-chart-top">
        <div className="fw-rate-pair">
          <div className="fw-rate-box down">
            <span><Icon name="download" size={14} /> 实时下载</span>
            <strong className="fw-mono">{fmtRate(latest?.download ?? sliced.at(-1)?.download)}</strong>
            <small className="fw-mono">峰值 {sliced.length ? fmtRate(peakDownload) : MISSING}</small>
          </div>
          <div className="fw-rate-box up">
            <span><Icon name="upload" size={14} /> 实时上传</span>
            <strong className="fw-mono">{fmtRate(latest?.upload ?? sliced.at(-1)?.upload)}</strong>
            <small className="fw-mono">峰值 {sliced.length ? fmtRate(peakUpload) : MISSING}</small>
          </div>
          {latestWithSplit && (
            <div className="fw-rate-split">
              <span className="fw-mono"><i className="seg-vpn" aria-hidden="true" />VPN {fmtRate(latestWithSplit.vpnRate)}</span>
              <span className="fw-mono"><i className="seg-direct" aria-hidden="true" />DIRECT {fmtRate(latestWithSplit.directRate)}</span>
            </div>
          )}
        </div>
        {showWindowSwitch && (
          <div className="fw-seg" role="group" aria-label="实时曲线时间范围">
            {([['1m', '1 分钟'], ['5m', '5 分钟'], ['1h', '1 小时']] as const).map(([key, label]) => (
              <button key={key} type="button" aria-pressed={range === key} onClick={() => setRange(key)}>{label}</button>
            ))}
          </div>
        )}
      </div>

      <div className="fw-chart-canvas" style={{ height }}>
        <svg
          className="fw-spark-svg"
          style={{ height }}
          viewBox={`0 0 ${width} ${plotH}`}
          role="img"
          aria-label="实时下载与上传速率双曲线图"
          onMouseMove={handleMove}
          onMouseLeave={() => setHoverIdx(undefined)}
        >
          {[0, 0.5, 1].map(frac => {
            const y = padT + (1 - frac) * innerH
            const label = fmtRate(max * frac)
            return (
              <g key={frac}>
                <line className="fw-grid" x1={padL} y1={y} x2={padL + innerW} y2={y} />
                <text className="fw-axis-text" x={padL - 6} y={y + 3.5} textAnchor="end">{label}</text>
              </g>
            )
          })}
          {xTicks.map(([x, txt, anchor]) => (
            <text key={`${txt}-${anchor}`} className="fw-axis-text" x={x} y={plotH - 5} textAnchor={anchor}>{txt}</text>
          ))}
          {down.area && <path className="fw-area-down" d={down.area} />}
          {up.area && <path className="fw-area-up" d={up.area} />}
          {down.line && <path className="fw-line-down" d={down.line} />}
          {up.line && <path className="fw-line-up" d={up.line} />}
          {down.dots.map(([x, y], i) => <circle key={`d-${i}`} cx={x} cy={y} r="3.5" className="fw-dot-down" />)}
          {up.dots.map(([x, y], i) => <circle key={`u-${i}`} cx={x} cy={y} r="3.5" className="fw-dot-up" />)}
          {activeSample && activeX !== undefined && (
            <g>
              <line className="fw-crosshair" x1={activeX} y1={padT} x2={activeX} y2={padT + innerH} />
              {activeSample.download !== undefined && <circle cx={activeX} cy={yFor(activeSample.download)} r="4" className="fw-dot-down" />}
              {activeSample.upload !== undefined && <circle cx={activeX} cy={yFor(activeSample.upload)} r="4" className="fw-dot-up" />}
            </g>
          )}
        </svg>
        {activeSample && activeX !== undefined && (
          <div
            className="fw-chart-tooltip"
            style={{ left: `${Math.min(72, Math.max(12, (activeX / width) * 100))}%` }}
            role="status"
          >
            <div className="fw-mono fw-tooltip-time">{fmtClock(activeSample.ts)}</div>
            <div className="fw-tooltip-row"><i className="seg-direct" style={{ background: 'var(--fw-download)' }} />下载 <span className="fw-mono">{fmtRate(activeSample.download)}</span></div>
            <div className="fw-tooltip-row"><i style={{ background: 'var(--fw-upload)' }} />上传 <span className="fw-mono">{fmtRate(activeSample.upload)}</span></div>
            {(activeSample.vpnRate !== undefined || activeSample.directRate !== undefined) && (
              <div className="fw-tooltip-split fw-mono">VPN {fmtRate(activeSample.vpnRate)} · DIRECT {fmtRate(activeSample.directRate)}</div>
            )}
          </div>
        )}
      </div>

      <div className="fw-chart-foot">
        <span className="fw-chart-legend">
          <span><i style={{ background: 'var(--fw-download)' }} />下载速率</span>
          <span><i style={{ background: 'var(--fw-upload)' }} />上传速率</span>
          {stale ? (sliced.length > 0 ? '· 刷新失败，显示上次采样' : '· 暂时无法获取实时速率采样') : ''}
        </span>
        <span>已连续采样 <span className="fw-mono">{sliced.length}</span> 点（覆盖 {spanLabel}，切页保留曲线）</span>
      </div>
    </div>
  )
}

export function HourlyBars({ hourly }: { hourly?: (number | null)[] }) {
  if (!hourly?.length) return <EmptyState title="暂无小时采样记录" description="设备产生网关流量后将按小时展示趋势。" />
  const max = Math.max(1, ...hourly.map(v => v ?? 0))
  return (
    <div className="fw-hourly">
      <div className="fw-hourly-bars" role="img" aria-label="近 24 小时每小时流量柱状图">
        {hourly.map((value, idx) => (
          <div key={idx} className="fw-hourly-col" title={`${23 - idx} 小时前 · ${value === null ? '无采样' : fmtBytes(value)}`}>
            <i
              className={value === null ? 'empty' : value > 0 ? 'filled' : 'zero'}
              style={{ height: value === null ? '12%' : `${Math.max(4, (100 * value) / max)}%` }}
            />
          </div>
        ))}
      </div>
      <div className="fw-hourly-axis">
        <span>23 小时前</span>
        <span>12 小时前</span>
        <span>当前小时（空白虚线表示无采样）</span>
      </div>
    </div>
  )
}

export function ConnectionsTable({
  rows = [],
  state,
  reason,
  compact,
}: {
  rows?: WebConnection[]
  state?: string
  reason?: string
  compact?: boolean
}) {
  const [search, setSearch] = useState('')
  const [protocol, setProtocol] = useState('')
  const [route, setRoute] = useState('')

  if (state === 'gateway_stopped' || state === 'unavailable') {
    return <EmptyState title="暂无活跃连接" description={reason || 'Mihomo 数据面未运行，无活跃连接采样。'} />
  }

  const protocols = [...new Set(rows.map(c => c.protocol).filter(Boolean))] as string[]
  const q = search.trim().toLowerCase()
  const filtered = rows.filter(c => {
    if (protocol && c.protocol !== protocol) return false
    if (route && (c.route || 'UNKNOWN') !== route) return false
    if (!q) return true
    return [c.device_name, c.destination, c.address, c.source_ip, c.rule, c.provider].join(' ').toLowerCase().includes(q)
  })

  return (
    <div className="fw-conn-block">
      <div className="fw-toolbar">
        <label className="fw-search">
          <Icon name="search" size={14} />
          <input type="search" placeholder="筛选域名、IP、规则或设备" aria-label="搜索连接" value={search} onChange={e => setSearch(e.target.value)} />
        </label>
        <select aria-label="协议筛选" value={protocol} onChange={e => setProtocol(e.target.value)}>
          <option value="">全部协议</option>
          {protocols.map(p => <option key={p} value={p}>{p.toUpperCase()}</option>)}
        </select>
        <select aria-label="出口筛选" value={route} onChange={e => setRoute(e.target.value)}>
          <option value="">全部出口</option>
          <option value="VPN">VPN</option>
          <option value="DIRECT">DIRECT</option>
          <option value="UNKNOWN">未归类</option>
        </select>
        <span className="fw-toolbar-count fw-mono">{filtered.length} / {rows.length} 条</span>
      </div>
      {filtered.length ? (
        <div className="fw-table-wrap fw-table-scroll">
          <table className="fw-table">
            <thead>
              <tr>
                {!compact && <th>客户端</th>}
                <th>域名 / 目标</th>
                <th>协议</th>
                <th>出口</th>
                {!compact && <th>规则</th>}
                <th>时长</th>
                <th className="num">下载</th>
                <th className="num">上传</th>
              </tr>
            </thead>
            <tbody>
              {filtered.slice(0, 120).map((c, i) => (
                <tr key={c.id || i}>
                  {!compact && (
                    <td>
                      <div className="fw-cell-main">
                        <DeviceTypeIcon type={c.device_type} size={14} />
                        <span>{c.device_name || c.source_ip || MISSING}</span>
                      </div>
                      {c.device_name && <small className="fw-mono">{c.source_ip}</small>}
                    </td>
                  )}
                  <td className="fw-cell-dest">
                    <span className="fw-mono">{redact(c.destination || MISSING)}</span>
                    {c.address && c.address !== c.destination && <small className="fw-mono">{c.address}</small>}
                  </td>
                  <td><span className="fw-chip">{(c.protocol || MISSING).toUpperCase()}</span></td>
                  <td>
                    <Badge tone={c.route === 'VPN' ? 'info' : c.route === 'DIRECT' ? 'ok' : 'warn'} dot={false}>
                      {routeName(c.route)}
                    </Badge>
                    {(c.provider || c.chains?.length) && (
                      <small>{redact(c.provider || c.chains?.slice(0, 2).join(' → ') || '')}</small>
                    )}
                  </td>
                  {!compact && <td className="fw-cell-rule">{redact(c.rule || MISSING)}</td>}
                  <td className="fw-mono">{elapsedDuration(c.start)}</td>
                  <td className="num fw-mono">{fmtBytes(c.download)}</td>
                  <td className="num fw-mono">{fmtBytes(c.upload)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <EmptyState title="没有匹配的活跃连接" description="请放宽筛选条件，或确认设备当前正在通过网关传输数据。" />
      )}
    </div>
  )
}

export function ConfirmDialog({
  title,
  description,
  confirmLabel,
  danger,
  busy,
  onCancel,
  onConfirm,
  children,
}: {
  title: string
  description?: string
  confirmLabel: string
  danger?: boolean
  busy?: boolean
  onCancel: () => void
  onConfirm: () => void
  children?: ReactNode
}) {
  const modalRef = useRef<HTMLDivElement>(null)
  const cancelRef = useRef<HTMLButtonElement>(null)
  const confirmRef = useRef<HTMLButtonElement>(null)
  const closeRef = useRef<HTMLButtonElement>(null)
  const busyRef = useRef(busy)
  const onCancelRef = useRef(onCancel)
  busyRef.current = busy
  onCancelRef.current = onCancel

  useEffect(() => {
    const prev = document.activeElement as HTMLElement | null
    cancelRef.current?.focus()
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault()
        e.stopPropagation()
        if (!busyRef.current) onCancelRef.current()
      } else if (e.key === 'Tab') {
        const focusables = [closeRef.current, cancelRef.current, confirmRef.current].filter((el): el is HTMLButtonElement => !!el && !el.disabled)
        if (!focusables.length) {
          e.preventDefault()
          modalRef.current?.focus()
          return
        }
        const idx = focusables.indexOf(document.activeElement as HTMLButtonElement)
        if (e.shiftKey && idx <= 0) {
          e.preventDefault()
          focusables[focusables.length - 1].focus()
        } else if (!e.shiftKey && (idx === -1 || idx === focusables.length - 1)) {
          e.preventDefault()
          focusables[0].focus()
        }
      }
    }
    window.addEventListener('keydown', onKey, true)
    return () => {
      window.removeEventListener('keydown', onKey, true)
      prev?.focus?.()
    }
  }, [])

  return (
    <div className="fw-modal-backdrop" onClick={() => { if (!busy) onCancel() }}>
      <div ref={modalRef} tabIndex={-1} className="fw-modal" role="alertdialog" aria-modal="true" aria-labelledby="fw-confirm-title" onClick={e => e.stopPropagation()}>
        <div className="fw-modal-head">
          <h3 id="fw-confirm-title">{title}</h3>
          <button ref={closeRef} type="button" className="fw-icon-btn" aria-label="关闭对话框" disabled={busy} onClick={onCancel}>
            <Icon name="x" size={16} />
          </button>
        </div>
        {description && <p className="fw-modal-desc">{description}</p>}
        {children}
        <div className="fw-modal-foot">
          <button ref={cancelRef} type="button" className="fw-btn" disabled={busy} onClick={onCancel}>取消</button>
          <button ref={confirmRef} type="button" className={`fw-btn ${danger ? 'fw-btn-danger' : 'fw-btn-primary'}`} disabled={busy} onClick={onConfirm}>
            {busy ? '处理中…' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}
