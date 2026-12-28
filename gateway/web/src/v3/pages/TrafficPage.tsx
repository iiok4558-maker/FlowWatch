import { useEffect, useMemo, useState } from 'react'
import { useFlowWatch } from '../../state/FlowWatchContext'
import { formatDateTime, MISSING, redact, sumAmounts } from '../../state/model'
import type { TrafficSubject } from '../../types'
import { DeviceTypeIcon, Icon } from '../icons'
import { Badge, Card, DistributionBar, EmptyState, fmtBytes, fmtRate, HourlyBars, ReadBanner, ThroughputChart } from '../ui'

type TrafficTab = 'overview' | 'distribution' | 'ranking' | 'trends'
type RangeKey = 'live' | 'today' | '24h' | '7d' | '30d' | 'custom'
type RankSort = 'total' | 'download' | 'upload'
type FamilyFilter = 'all' | 'ipv4' | 'ipv6'

interface SubjectRow {
  key: string
  deviceId?: string
  name: string
  host?: string
  deviceType?: string
  mac?: string
  download?: number
  upload?: number
  total?: number
  vpnBytes?: number
  directBytes?: number
  hourly?: (number | null)[]
}

function toSubjectRows(subjects: TrafficSubject[] | undefined, isLive: boolean): SubjectRow[] {
  return (subjects ?? []).map((s, idx) => {
    const raw = s as TrafficSubject & { parts?: Array<{ egress_type: string; download_bytes: number; upload_bytes: number }>; hourly?: (number | null)[] }
    const download = isLive ? s.download_rate ?? s.download : s.download_24h ?? s.download
    const upload = isLive ? s.upload_rate ?? s.upload : s.upload_24h ?? s.upload
    const total = sumAmounts({ total: s.total, download, upload })
    const vpnBytes = raw.parts?.filter(p => p.egress_type === 'VPN').reduce((acc, p) => acc + p.download_bytes + p.upload_bytes, 0)
    const directBytes = raw.parts?.filter(p => p.egress_type === 'DIRECT').reduce((acc, p) => acc + p.download_bytes + p.upload_bytes, 0)
    return {
      key: s.id || s.device_id || `${s.ip || s.app_name || 'row'}-${idx}`,
      deviceId: s.device_id || s.id,
      name: s.app_name || s.display_name || s.name || s.host || s.ip || '未归因',
      host: s.host && s.app_name ? s.host : undefined,
      deviceType: s.device_type,
      mac: s.mac,
      download,
      upload,
      total,
      vpnBytes,
      directBytes,
      hourly: raw.hourly,
    }
  })
}

export function TrafficPage() {
  const store = useFlowWatch()
  const [tab, setTab] = useState<TrafficTab>('overview')
  const [range, setRange] = useState<RangeKey>('24h')
  const [family, setFamily] = useState<FamilyFilter>('all')
  const [dualStack, setDualStack] = useState<{
    family: string
    measurement_state: string
    schema_ready: boolean
    accounting_enabled?: boolean
    last_error?: string
    totals?: { direct: number; vpn: number; unknown: number; upload: number; download: number; total: number }
    devices?: Array<{ device_id: string; direct: number; vpn: number; unknown: number; upload: number; download: number; total: number }>
  } | null>(null)
  const [dualStackErr, setDualStackErr] = useState<string>('')
  const [dualStackLoading, setDualStackLoading] = useState(false)
  const [rankSort, setRankSort] = useState<RankSort>('total')
  const isUnsupportedRange = range === '7d' || range === '30d' || range === 'custom'

  useEffect(() => {
    if (family === 'all' || isUnsupportedRange) {
      setDualStack(null)
      setDualStackErr('')
      setDualStackLoading(false)
      return
    }
    let reqSeq = 0
    let activeController: AbortController | null = null
    const win = range === 'live' ? 'live' : '24h'
    const runFetch = () => {
      if (activeController) activeController.abort()
      const ctrl = new AbortController()
      activeController = ctrl
      const seq = ++reqSeq
      setDualStackLoading(true)
      void fetch(`/api/v1/v2/traffic/dual-stack?family=${family}&window=${win}`, {
        credentials: 'same-origin',
        signal: ctrl.signal,
      })
        .then(async res => {
          if (!res.ok) throw new Error(`HTTP ${res.status}`)
          return res.json()
        })
        .then(data => {
          if (seq !== reqSeq || ctrl.signal.aborted) return
          setDualStack(data)
          setDualStackErr('')
          setDualStackLoading(false)
        })
        .catch(err => {
          if (ctrl.signal.aborted || seq !== reqSeq) return
          // NEVER retain stale data from another address family on failure.
          setDualStack(null)
          setDualStackErr(err instanceof Error ? err.message : '请求失败')
          setDualStackLoading(false)
        })
    }
    // Clear previous family immediately to avoid cross-family flash/bleed.
    setDualStack(null)
    setDualStackErr('')
    runFetch()
    const timer = range === 'live' ? window.setInterval(runFetch, 5000) : null
    return () => {
      reqSeq++
      if (timer !== null) window.clearInterval(timer)
      if (activeController) activeController.abort()
    }
  }, [family, range, isUnsupportedRange])
  const [customStart, setCustomStart] = useState('')
  const [customEnd, setCustomEnd] = useState('')

  const isLive = range === 'live'
  const isFamilyFiltered = family !== 'all'
  const dsReady = isFamilyFiltered && !!dualStack?.schema_ready && !dualStackErr
  const liveSnap = store.trafficLive.data
  const dailySnap = store.traffic24h.data
  const activeSnap = isLive ? liveSnap : dailySnap
  const stopped = liveSnap?.measurement_state === 'stopped' || liveSnap?.gateway_state === 'stopped' || store.overview.data?.gateway?.state === 'stopped'

  const filteredTotals = useMemo(() => {
    if (!isFamilyFiltered) return activeSnap?.totals
    if (!dsReady || !dualStack?.totals) return undefined
    const t = dualStack.totals
    return {
      download: t.download,
      upload: t.upload,
      total: t.total,
      vpn: { total: t.vpn },
      direct: { total: t.direct },
      unknown: { total: t.unknown },
    }
  }, [isFamilyFiltered, dsReady, dualStack, activeSnap?.totals])

  const deviceRows = useMemo(() => {
    if (isFamilyFiltered) {
      if (!dsReady || !dualStack?.devices) return []
      const mapped: SubjectRow[] = dualStack.devices.map(d => ({
        key: d.device_id,
        deviceId: d.device_id,
        name: d.device_id,
        download: d.download,
        upload: d.upload,
        total: d.total,
        vpnBytes: d.vpn,
        directBytes: d.direct,
      }))
      return mapped.sort((a, b) => (b[rankSort] ?? -1) - (a[rankSort] ?? -1))
    }
    const list = toSubjectRows(activeSnap?.devices, isLive)
    return [...list].sort((a, b) => (b[rankSort] ?? -1) - (a[rankSort] ?? -1))
  }, [isFamilyFiltered, dsReady, dualStack?.devices, activeSnap?.devices, isLive, rankSort])

  const appRows = useMemo(() => {
    return toSubjectRows(activeSnap?.host_apps, isLive).sort((a, b) => (b.total ?? -1) - (a.total ?? -1))
  }, [activeSnap?.host_apps, isLive])

  // Aggregate hourly buckets across all devices (null where no device recorded a sample)
  const combinedHourly = useMemo<(number | null)[] | undefined>(() => {
    const rows = (dailySnap?.devices ?? []) as Array<{ hourly?: (number | null)[] }>
    if (!rows.some(r => r.hourly?.length)) return undefined
    const len = 24
    const out: (number | null)[] = Array(len).fill(null)
    for (const r of rows) {
      if (!r.hourly) continue
      for (let i = 0; i < Math.min(len, r.hourly.length); i++) {
        const val = r.hourly[i]
        if (val !== null && val !== undefined) {
          out[i] = (out[i] ?? 0) + val
        }
      }
    }
    return out
  }, [dailySnap?.devices])

  const formatMetric = (value?: number) => (isLive ? (stopped ? '无采样' : fmtRate(value)) : fmtBytes(value))
  const activeDeviceRows = isLive && stopped ? [] : deviceRows.filter(r => r.total !== 0)
  const zeroDeviceRows = isLive && stopped ? [] : deviceRows.filter(r => r.total === 0)

  const rangeBadge = range === 'today'
    ? '今日汇总 + 滚动 24h 明细'
    : range === 'live'
      ? '实时速率快照'
      : range === '24h'
        ? '滚动 24 小时账本'
        : '后端暂未采集该区间'

  const matchingDeviceId = (row: SubjectRow) => {
    if (row.mac) {
      const found = store.deviceByMac.get(row.mac.toLowerCase())
      if (found?.id) return found.id
    }
    if (row.deviceId) {
      const found = store.deviceById.get(row.deviceId)
      if (found?.id) return found.id
    }
    return undefined
  }

  return (
    <>
      <ReadBanner
        error={store.trafficLive.error || store.traffic24h.error}
        loading={!liveSnap && !dailySnap && (store.trafficLive.loading || store.traffic24h.loading)}
        hasData={!!liveSnap || !!dailySnap}
        lastUpdatedAt={store.traffic24h.updatedAt || store.trafficLive.updatedAt}
        retry={() => { void store.refreshSlice('trafficLive', { force: true }); void store.refreshSlice('traffic24h', { force: true }) }}
      />

      {stopped && (
        <div className="fw-banner fw-banner-warn" role="status">
          <Icon name="alertTriangle" size={16} />
          <span>网关未运行，当前无实时采样；以下保留历史账本记录，不代表实际家庭流量为零。</span>
        </div>
      )}

      {/* 时间范围选择器 */}
      <div className="fw-toolbar" style={{ marginBottom: 14 }}>
        <div className="fw-seg" role="group" aria-label="流量统计时间范围">
          {([
            ['today', '今日'],
            ['24h', '最近 24 小时'],
            ['live', '实时'],
            ['7d', '最近 7 天'],
            ['30d', '最近 30 天'],
            ['custom', '自定义'],
          ] as const).map(([key, label]) => (
            <button key={key} type="button" aria-pressed={range === key} onClick={() => setRange(key)}>{label}</button>
          ))}
        </div>
        <div className="fw-seg" role="group" aria-label="地址族筛选">
          {([
            ['all', '全部'],
            ['ipv4', 'IPv4'],
            ['ipv6', 'IPv6'],
          ] as const).map(([key, label]) => (
            <button key={key} type="button" aria-pressed={family === key} onClick={() => setFamily(key)}>{label}</button>
          ))}
        </div>
        <Badge tone={isUnsupportedRange ? 'warn' : 'info'} dot={false}>{rangeBadge}</Badge>
        <button type="button" className="fw-btn fw-btn-sm" style={{ marginLeft: 'auto' }} onClick={() => { void store.refreshSlice('trafficLive'); void store.refreshSlice('traffic24h') }}>
          <Icon name="refresh" size={14} /> 刷新统计
        </button>
      </div>

      {family !== 'all' && !isUnsupportedRange && (
        <div className={`fw-banner ${dualStackErr ? 'fw-banner-warn' : 'fw-banner-info'}`} role="status" style={{ marginBottom: 12, flexWrap: 'wrap', gap: 8 }}>
          <Icon name="info" size={14} />
          <div style={{ flex: 1, minWidth: 220 }}>
            <span>
              {dualStackErr
                ? `${family.toUpperCase()} 统计读取失败（${dualStackErr}），已清空陈旧数据，避免混入其他地址族。`
                : dualStackLoading && !dualStack
                  ? `正在加载 ${family.toUpperCase()} 账本数据…`
                  : dualStack?.schema_ready && dualStack.totals
                    ? `${family.toUpperCase()} 账本视图（状态：${dualStack.measurement_state}）：总计 ${fmtBytes(dualStack.totals.total)}（VPN ${fmtBytes(dualStack.totals.vpn)} · DIRECT ${fmtBytes(dualStack.totals.direct)} · UNKNOWN ${fmtBytes(dualStack.totals.unknown)}）`
                    : '当前使用兼容账本，双栈统计尚未启用；原有“全部”账本统计不受影响，未采集数据不伪造为零。'}
            </span>
            {dualStack && !dualStack.schema_ready && (
              <details style={{ marginTop: 4, fontSize: 12 }}>
                <summary>查看技术详情</summary>
                <span className="fw-mono">measurement_state={dualStack.measurement_state} · schema_ready=false · accounting_enabled={String(dualStack.accounting_enabled ?? true)}</span>
              </details>
            )}
          </div>
        </div>
      )}

      {range === 'custom' && (
        <div className="fw-toolbar">
          <label className="fw-sub">开始日期 <input type="date" aria-label="开始日期" value={customStart} onChange={e => setCustomStart(e.target.value)} /></label>
          <label className="fw-sub">结束日期 <input type="date" aria-label="结束日期" value={customEnd} onChange={e => setCustomEnd(e.target.value)} /></label>
        </div>
      )}

      {/* 四视图子导航 */}
      <div className="fw-tabs" role="tablist" aria-label="流量分析视图">
        {([
          ['overview', '总览'],
          ['distribution', '出口分布'],
          ['ranking', '设备排行'],
          ['trends', '历史趋势'],
        ] as const).map(([key, label]) => (
          <button key={key} type="button" role="tab" aria-selected={tab === key} onClick={() => setTab(key)}>
            {label}
          </button>
        ))}
      </div>

      {isUnsupportedRange ? (
        <Card title="时间范围数据说明" subtitle="严格诚实口径：绝不把未采集的历史数据伪造或显示为 0 B">
          <EmptyState
            title={`后端账本暂未提供“${range === '7d' ? '最近 7 天' : range === '30d' ? '最近 30 天' : '自定义区间'}”历史聚合`}
            description="当前流量账本接口（/api/v1/v2/traffic）仅支持实时（live）与滚动 24 小时（24h）及今日总量汇总；7 天 / 30 天 / 自定义查询需在后续后端账本扩展阶段接入。请切回“今日 / 最近 24 小时 / 实时”查看真实采集数据。"
            action={<button type="button" className="fw-btn fw-btn-primary fw-btn-sm" onClick={() => setRange('24h')}>返回最近 24 小时</button>}
          />
        </Card>
      ) : (
        <div className="fw-grid-12 fw-grid-equal">
          {/* 账本边界披露 */}
          <div className="col-span-12">
            <div className="fw-notice" style={{ margin: 0 }}>
              <strong>采集口径说明：</strong>
              {redact(dailySnap?.coverage_note || dailySnap?.coverage_scope || liveSnap?.coverage_note || '流量数据来自 Mihomo 逻辑会话账本，仅覆盖经网关转发的流量；绕过网关或主路由直接转发的 IPv6 流量不在统计内。')}
              {dailySnap?.unattributed_bytes !== undefined && (
                <span> · 未归因流量：<strong className="fw-mono">{fmtBytes(dailySnap.unattributed_bytes)}</strong></span>
              )}
              {dailySnap?.sampled_at && (
                <span> · 更新于 <span className="fw-mono">{formatDateTime(dailySnap.sampled_at)}</span></span>
              )}
            </div>
          </div>

          {tab === 'overview' && (
            <>
              <div className="col-span-12">
                <div className="fw-kpi-row">
                  <div className="fw-kpi">
                    <span>{isFamilyFiltered ? `${family.toUpperCase()} 合计` : range === 'today' ? '今日累计' : isLive ? '当前总速率' : '24h 账本总计'}</span>
                    <strong className="fw-mono">{isFamilyFiltered ? (dsReady ? fmtBytes(filteredTotals?.total) : MISSING) : range === 'today' ? fmtBytes(dailySnap?.today) : formatMetric(filteredTotals?.total)}</strong>
                  </div>
                  <div className="fw-kpi">
                    <span>VPN 出口</span>
                    <strong className="fw-mono">{isFamilyFiltered ? (dsReady ? fmtBytes(filteredTotals?.vpn?.total) : MISSING) : formatMetric(filteredTotals?.vpn?.total)}</strong>
                  </div>
                  <div className="fw-kpi">
                    <span>DIRECT 出口</span>
                    <strong className="fw-mono">{isFamilyFiltered ? (dsReady ? fmtBytes(filteredTotals?.direct?.total) : MISSING) : formatMetric(filteredTotals?.direct?.total)}</strong>
                  </div>
                  <div className="fw-kpi">
                    <span>未知 / 未归类</span>
                    <strong className="fw-mono">{isFamilyFiltered ? (dsReady ? fmtBytes(filteredTotals?.unknown?.total) : MISSING) : formatMetric(filteredTotals?.unknown?.total)}</strong>
                  </div>
                  <div className="fw-kpi">
                    <span>未归因（24h）</span>
                    <strong className="fw-mono">{isFamilyFiltered ? MISSING : dailySnap?.unattributed_bytes === undefined ? MISSING : fmtBytes(dailySnap.unattributed_bytes)}</strong>
                  </div>
                </div>
              </div>
              <div className="col-span-8">
                <Card title={isFamilyFiltered ? `${family.toUpperCase()} 实时吞吐趋势` : '实时吞吐趋势'} subtitle={isFamilyFiltered ? '仅显示所选地址族采样，绝不混入全量曲线' : '与首页共享同一采样缓冲，切页不中断；悬停查看明细'} className="fw-card-fill">
                  {isFamilyFiltered ? (
                    <EmptyState
                      title={dsReady ? `${family.toUpperCase()} 区间累计已切换（${fmtBytes(filteredTotals?.total)}）` : `暂无独立 ${family.toUpperCase()} 实时曲线`}
                      description={dsReady ? '双栈明细按时间窗从后台账本独立聚合，避免将全量曲线误标为单地址族。' : '当前使用兼容账本，双栈分族统计尚未启用。'}
                    />
                  ) : (
                    <ThroughputChart
                      samples={store.throughputHistory}
                      latest={liveSnap?.totals ?? store.overview.data?.live}
                      stopped={stopped}
                      stale={store.trafficLive.error}
                      height={208}
                    />
                  )}
                </Card>
              </div>
              <div className="col-span-4">
                <Card title="出口流量分布" subtitle={isFamilyFiltered ? `${family.toUpperCase()} 地址族构成` : isLive ? '实时速率构成' : '滚动 24 小时构成'} className="fw-card-fill">
                  <DistributionBar
                    totals={filteredTotals}
                    unattributedBytes={isFamilyFiltered || isLive ? undefined : dailySnap?.unattributed_bytes}
                    stopped={stopped}
                  />
                </Card>
              </div>
              <div className="col-span-12">
                <Card title="主机与网关应用流量" subtitle={appRows.length ? '基于真实连接归因' : '当前时段暂无应用归因'}>
                  {appRows.length ? (
                    <div className="fw-table-wrap">
                      <table className="fw-table">
                        <thead>
                          <tr>
                            <th>主机 / 应用</th>
                            <th className="num">下载</th>
                            <th className="num">上传</th>
                            <th className="num">总计</th>
                          </tr>
                        </thead>
                        <tbody>
                          {appRows.map(row => (
                            <tr key={row.key}>
                              <th scope="row">
                                {row.name}
                                {row.host && <small className="fw-mono">{row.host}</small>}
                              </th>
                              <td className="num fw-mono">{formatMetric(row.download)}</td>
                              <td className="num fw-mono">{formatMetric(row.upload)}</td>
                              <td className="num fw-mono">{formatMetric(row.total)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <EmptyState title="暂无主机 / 应用流量记录" />
                  )}
                </Card>
              </div>
            </>
          )}

          {tab === 'distribution' && (
            <>
              <div className="col-span-7">
                <Card title="VPN 与 DIRECT 清分" subtitle={isFamilyFiltered ? `${family.toUpperCase()} 地址族构成` : isLive ? '实时吞吐出口分布' : '滚动 24 小时出口字节分布'}>
                  <DistributionBar
                    totals={filteredTotals}
                    unattributedBytes={isFamilyFiltered || isLive ? undefined : dailySnap?.unattributed_bytes}
                    stopped={stopped}
                  />
                </Card>
              </div>
              <div className="col-span-5">
                <Card title="IPv6 与未受控流量说明">
                  <div className="fw-notice warn" style={{ marginTop: 0 }}>
                    <strong>当前 IPv6 状态：</strong>{store.ipv6Report?.label || '待核验'}
                    <p style={{ margin: '6px 0 0' }}>
                      {store.ipv6Report?.summary || '当主路由持有 LAN IPv6 RA 且上游代理不支持原生 IPv6 时，绕行流量不会进入 Mihomo 账本，页面不将其错误显示为 0 B。'}
                    </p>
                  </div>
                  <p className="fw-sub">
                    未归因流量（{dailySnap?.unattributed_bytes === undefined ? '未采集' : fmtBytes(dailySnap.unattributed_bytes)}）包含未能绑定到明确客户端 MAC 的网关逻辑会话。
                  </p>
                </Card>
              </div>
            </>
          )}

          {tab === 'ranking' && (
            <div className="col-span-12">
              <Card
                title={`设备流量排行（${isLive ? '实时速率' : '最近 24 小时'}）`}
                subtitle="支持按下载、上传与总量排序；DIRECT / VPN 独立列示"
                action={
                  <div className="fw-seg" role="group" aria-label="排序依据">
                    {([['total', '总量'], ['download', '下载'], ['upload', '上传']] as const).map(([key, label]) => (
                      <button key={key} type="button" aria-pressed={rankSort === key} onClick={() => setRankSort(key)}>{label}</button>
                    ))}
                  </div>
                }
              >
                {activeDeviceRows.length ? (
                  <div className="fw-table-wrap">
                    <table className="fw-table">
                      <thead>
                        <tr>
                          <th>排名 / 设备</th>
                          <th className="num">下载</th>
                          <th className="num">上传</th>
                          <th className="num">VPN</th>
                          <th className="num">DIRECT</th>
                          <th className="num">总计</th>
                        </tr>
                      </thead>
                      <tbody>
                        {activeDeviceRows.map((row, idx) => {
                          const targetId = matchingDeviceId(row)
                          return (
                            <tr key={row.key}>
                              <th scope="row">
                                <div className="fw-cell-main">
                                  <span className="fw-chip fw-mono">{idx + 1}</span>
                                  {targetId ? (
                                    <button type="button" className="fw-dev-link" onClick={() => store.openDeviceDrawer(targetId)}>
                                      <DeviceTypeIcon type={row.deviceType} size={15} />
                                      <span>{row.name}</span>
                                    </button>
                                  ) : (
                                    <span className="fw-cell-main"><DeviceTypeIcon type={row.deviceType} size={15} />{row.name}</span>
                                  )}
                                </div>
                              </th>
                              <td className="num fw-mono">{formatMetric(row.download)}</td>
                              <td className="num fw-mono">{formatMetric(row.upload)}</td>
                              <td className="num fw-mono">{row.vpnBytes === undefined ? MISSING : fmtBytes(row.vpnBytes)}</td>
                              <td className="num fw-mono">{row.directBytes === undefined ? MISSING : fmtBytes(row.directBytes)}</td>
                              <td className="num fw-mono"><strong>{formatMetric(row.total)}</strong></td>
                            </tr>
                          )
                        })}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <EmptyState title="当前时段暂无有效设备流量" description={stopped ? '网关已停止，无实时采样。' : '当设备通过网关传输流量后将自动计入排行。'} />
                )}
                {zeroDeviceRows.length > 0 && (
                  <details className="fw-fold" style={{ marginTop: 12 }}>
                    <summary>零用量记录（{zeroDeviceRows.length} 台）</summary>
                    <div className="fw-table-wrap">
                      <table className="fw-table">
                        <tbody>
                          {zeroDeviceRows.map(row => (
                            <tr key={row.key}>
                              <th scope="row">{row.name}</th>
                              <td className="num fw-mono">{formatMetric(row.download)}</td>
                              <td className="num fw-mono">{formatMetric(row.upload)}</td>
                              <td className="num fw-mono">{formatMetric(row.total)}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </details>
                )}
              </Card>
            </div>
          )}

          {tab === 'trends' && (
            <div className="col-span-12">
              <Card
                title="24 小时整点趋势（汇总）"
                subtitle="由各设备真实 hourly 分桶汇总，空白虚线代表无采样而非 0 B"
              >
                <HourlyBars hourly={combinedHourly} />
                {range === 'today' && (
                  <p className="fw-sub" style={{ marginTop: 10 }}>
                    今日累计总量：<strong className="fw-mono">{fmtBytes(dailySnap?.today)}</strong>（由后端今日计数器提供）。
                  </p>
                )}
              </Card>
            </div>
          )}
        </div>
      )}
    </>
  )
}
