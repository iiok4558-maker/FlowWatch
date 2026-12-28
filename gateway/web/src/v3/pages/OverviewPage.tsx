import { useMemo } from 'react'
import { useFlowWatch } from '../../state/FlowWatchContext'
import {
  deviceLabel,
  extractNetworkEvents,
  formatShortTime,
  isOrdinaryDevice,
  MISSING,
  type NavPageId,
} from '../../state/model'
import { DeviceTypeIcon, Icon } from '../icons'
import { Badge, Card, DistributionBar, EmptyState, fmtBytes, fmtRate, ReadBanner, ThroughputChart } from '../ui'

export function OverviewPage({ onNavigate }: { onNavigate: (page: NavPageId) => void }) {
  const store = useFlowWatch()
  const ov = store.overview.data
  const gateway = ov?.gateway
  const stopped = !!gateway?.state && gateway.state !== 'running'
  const dep = store.deploymentStatus
  const counts = store.deviceCounts
  const provider = ov?.active_provider
  const totalIssues = (ov?.error_count ?? 0) + (ov?.warning_count ?? ov?.warnings?.length ?? 0)
  const ipv6 = store.ipv6Report

  const activeDevices = useMemo(() => {
    const list = store.deviceList.filter(isOrdinaryDevice)
    return list
      .filter(d => (d.traffic?.total ?? 0) > 0 || ((d.live?.download ?? 0) + (d.live?.upload ?? 0)) > 0 || d.presence === 'online')
      .sort((a, b) => {
        const ra = (a.live?.download ?? 0) + (a.live?.upload ?? 0)
        const rb = (b.live?.download ?? 0) + (b.live?.upload ?? 0)
        if ((ra > 0) !== (rb > 0)) return rb > 0 ? 1 : -1
        if (rb !== ra) return rb - ra
        if ((a.presence === 'online') !== (b.presence === 'online')) return b.presence === 'online' ? 1 : -1
        return (b.traffic?.total ?? 0) - (a.traffic?.total ?? 0)
      })
      .slice(0, 6)
  }, [store.deviceList])

  const maxActivity = Math.max(1, ...activeDevices.map(d => d.traffic?.total ?? 0))

  const events = useMemo(() => extractNetworkEvents({
    overview: ov,
    deployment: store.deployment.data,
    devices: store.deviceList,
    logs: store.logs.data,
  }), [ov, store.deployment.data, store.deviceList, store.logs.data])

  const hasOverview = !!ov
  const healthLabel = !hasOverview ? (store.overview.error ? '无法获取状态' : '检测中')
    : stopped ? '网关已停止'
    : ov?.healthy === false ? `发现异常（${totalIssues}）`
    : ipv6?.bypass_risk ? '运行良好 · 存在提示'
    : ov?.healthy === true ? '网络健康'
    : '检测中'

  const healthTone = !hasOverview ? (store.overview.error ? 'warn' : 'neutral')
    : stopped || ov?.healthy === false ? 'danger'
    : ipv6?.bypass_risk || totalIssues > 0 ? 'warn'
    : ov?.healthy === true ? 'ok'
    : 'neutral'

  const vpnReady = !stopped && !!provider?.available && (ov?.vpn_state === 'effective' || provider?.state === 'READY')
  const countVal = (n: number) => (hasOverview || !!store.devices.data ? n : MISSING)

  return (
    <>
      <ReadBanner
        error={store.overview.error}
        loading={!ov && store.overview.loading}
        hasData={hasOverview}
        lastUpdatedAt={store.overview.updatedAt}
        retry={() => void store.refreshAllVisible()}
      />

      {/* 第一层：网关运行状态与核心指标（无部署操作、无解除按钮、无路由器密码） */}
      <section className="fw-status-strip" aria-label="核心网络状态">
        <div className="fw-status-cell">
          <div className="fw-status-cell-top">
            <span>网关状态</span>
            <Badge tone={stopped ? 'danger' : gateway?.state === 'running' ? 'ok' : dep.tone}>{stopped ? '已停止' : gateway?.state === 'running' ? '运行中' : dep.label}</Badge>
          </div>
          <div className="fw-status-cell-val">{dep.label}</div>
          <div className="fw-status-cell-meta">
            <span className="fw-mono">{gateway?.lan_ip || MISSING}</span> ·{' '}
            <button type="button" className="fw-link-inline" onClick={() => onNavigate('deployment')}>
              部署管理
            </button>
          </div>
        </div>

        <div className="fw-status-cell">
          <div className="fw-status-cell-top">
            <span>VPN 出口状态</span>
            <Badge tone={vpnReady ? 'ok' : stopped ? 'neutral' : 'warn'}>
              {vpnReady ? '已连接' : stopped ? '未启动' : '待核验'}
            </Badge>
          </div>
          <div className="fw-status-cell-val">{provider?.name || (stopped ? '未生效' : MISSING)}</div>
          <div className="fw-status-cell-meta">
            <span className="fw-mono">{provider?.exit_ip || store.quality.data?.vpn_ip || ipv6?.egress_ip || '自动选择'}</span> ·{' '}
            {ipv6?.egress_loc || (ipv6?.vpn_label ?? 'IPv6 待核验')}
          </div>
        </div>

        <div className="fw-status-cell">
          <div className="fw-status-cell-top">
            <span>已接入设备</span>
            <Badge tone="info" dot={false}>在线 {countVal(counts.online_confirmed)}</Badge>
          </div>
          <div className="fw-status-cell-val fw-mono">{countVal(counts.enrolled)} <span style={{ fontSize: 13, fontWeight: 400, color: 'var(--fw-text-muted)' }}>/ {countVal(counts.current_clients)}</span></div>
          <div className="fw-status-cell-meta">
            受保护 <span className="fw-mono">{countVal(counts.protected_count)}</span> · 活跃连接 <span className="fw-mono">{ov?.connections ?? MISSING}</span>
          </div>
        </div>

        <div className="fw-status-cell">
          <div className="fw-status-cell-top">
            <span>智能分流设备</span>
            <Badge tone={healthTone}>
              {!hasOverview ? (store.overview.error ? '状态未知' : '检测中') : totalIssues > 0 ? `异常 ${totalIssues}` : healthTone === 'warn' ? '存在提示' : healthTone === 'ok' ? '正常' : '检测中'}
            </Badge>
          </div>
          <div className="fw-status-cell-val fw-mono">{countVal(counts.smart_split)} <span style={{ fontSize: 13, fontWeight: 400, color: 'var(--fw-text-muted)' }}>台</span></div>
          <div className="fw-status-cell-meta">
            等待生效 <span className="fw-mono">{countVal(counts.awaiting_network)}</span> ·{' '}
            <button type="button" className="fw-link-inline" onClick={() => onNavigate('logs')}>
              {healthLabel === '网络健康' ? '运行中心' : healthLabel}
            </button>
          </div>
        </div>
      </section>

      <div className="fw-grid-12 fw-grid-equal">
        {/* 第二层：实时流量趋势与 24 小时流量分布（等高） */}
        <div className="col-span-8">
          <Card
            className="fw-card-fill"
            title="实时吞吐趋势"
            subtitle="会话级缓存（最多 1 小时，切页保留曲线；悬停查看采样明细）"
            action={
              <button type="button" className="fw-btn fw-btn-sm" onClick={() => onNavigate('traffic')}>
                流量分析 <Icon name="chevronRight" size={14} />
              </button>
            }
          >
            <ThroughputChart
              samples={store.throughputHistory}
              latest={store.trafficLive.data?.totals ?? ov?.live}
              stopped={stopped}
              stale={store.overview.error || store.trafficLive.error}
              height={208}
            />
          </Card>
        </div>

        <div className="col-span-4">
          <Card
            className="fw-card-fill"
            title="24 小时流量分布"
            subtitle={`今日累计 ${stopped && !ov?.today ? '无采样' : fmtBytes(ov?.today ?? store.traffic24h.data?.today)}`}
            action={
              <button type="button" className="fw-btn fw-btn-sm" onClick={() => onNavigate('providers')}>
                VPN 出口
              </button>
            }
          >
            <div className="fw-kpi-row" style={{ gridTemplateColumns: 'repeat(2, minmax(0, 1fr))' }}>
              <div className="fw-kpi">
                <span>24h 账本总量</span>
                <strong className="fw-mono">{fmtBytes(store.traffic24h.data?.totals?.total ?? ov?.traffic_24h?.total)}</strong>
              </div>
              <div className="fw-kpi">
                <span>IPv6 实际状态</span>
                <strong style={{ fontSize: 13 }}>{ipv6?.label || '待检测'}</strong>
              </div>
            </div>
            <DistributionBar
              totals={store.traffic24h.data?.totals ?? ov?.traffic_24h}
              unattributedBytes={store.traffic24h.data?.unattributed_bytes}
              stopped={stopped}
            />
            {ipv6?.bypass_risk && (
              <p className="fw-notice warn" style={{ marginBottom: 0, marginTop: 'auto' }}>
                IPv6 经主路由 RA 管理且代理不支持原生 IPv6，绕行流量不在 Mihomo 账本内统计。
              </p>
            )}
          </Card>
        </div>

        {/* 第三层：终端流量排行与异常提醒（等高） */}
        <div className="col-span-7">
          <Card
            className="fw-card-fill"
            title="终端流量排行"
            subtitle="点击任一设备直接打开右侧详情抽屉"
            action={
              <button type="button" className="fw-btn fw-btn-sm" onClick={() => onNavigate('devices')}>
                全部设备 ({countVal(counts.current_clients)}) <Icon name="chevronRight" size={14} />
              </button>
            }
          >
            {activeDevices.length ? (
              <div className="fw-rank-list">
                {activeDevices.map(d => {
                  const total = d.traffic?.total ?? 0
                  const liveDown = d.live?.download
                  const liveUp = d.live?.upload
                  return (
                    <button
                      key={d.id || d.mac || d.ip}
                      type="button"
                      className="fw-rank-row"
                      disabled={!d.id}
                      onClick={() => d.id && store.openDeviceDrawer(d.id)}
                    >
                      <div className="fw-rank-name">
                        <DeviceTypeIcon type={d.device_type} role={d.role} size={16} />
                        <span>{deviceLabel(d)}</span>
                        {d.presence === 'online' && <Badge tone="ok">在线</Badge>}
                      </div>
                      <div className="fw-bar-track" aria-hidden="true">
                        <i style={{ width: `${Math.max(3, (100 * total) / maxActivity)}%` }} />
                      </div>
                      <div className="fw-rank-val fw-mono">
                        <strong>{fmtBytes(total)}</strong>
                        {((liveDown ?? 0) > 0 || (liveUp ?? 0) > 0) && (
                          <div className="fw-sub" style={{ textAlign: 'right' }}>↓ {fmtRate(liveDown)}</div>
                        )}
                      </div>
                    </button>
                  )
                })}
              </div>
            ) : store.overview.error && !hasOverview ? (
              <EmptyState title="暂时无法获取设备活动" description="请检查网关管理服务连接后重试。" />
            ) : (
              <EmptyState title="暂无活跃设备流量" description="当家庭终端通过网关产生访问后，将自动展示在此。" />
            )}
          </Card>
        </div>

        {/* E. 网络事件（过滤普通诊断日志） */}
        <div className="col-span-5">
          <Card
            className="fw-card-fill"
            title="异常与重要提醒"
            subtitle="仅展示需要关注的设备、VPN、身份与 IPv6 风险"
            action={
              <button type="button" className="fw-btn fw-btn-sm" onClick={() => onNavigate('logs')}>
                查看全部日志
              </button>
            }
          >
            {events.length ? (
              <ul className="fw-event-list">
                {events.map(ev => (
                  <li key={ev.id} className="fw-event-item">
                    <Badge tone={ev.level === 'error' ? 'danger' : ev.level === 'warn' ? 'warn' : 'info'} dot={false}>
                      {{ device: '设备', vpn: 'VPN', identity: '身份', ipv6: 'IPv6', deployment: '部署' }[ev.category]}
                    </Badge>
                    <div>
                      <strong>{ev.title}</strong>
                      <p>{ev.message}</p>
                      <div className="fw-event-meta">
                        {ev.timestamp && <span className="fw-mono">{formatShortTime(ev.timestamp)}</span>}
                        {ev.deviceId && (
                          <button
                            type="button"
                            className="fw-btn-ghost"
                            style={{ padding: 0, border: 0, color: 'var(--fw-accent)', fontSize: 11 }}
                            onClick={() => store.openDeviceDrawer(ev.deviceId!)}
                          >
                            查看设备
                          </button>
                        )}
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            ) : store.overview.error && !hasOverview ? (
              <EmptyState title="暂时无法获取网络事件" description="读取失败时无法判断网络是否平稳，请重试。" />
            ) : !hasOverview ? (
              <EmptyState title="正在读取网络事件" description="请稍候，正在同步最新状态。" />
            ) : (
              <EmptyState title="当前暂无重要网络事件" description="常规系统诊断提示已归入运行中心。" />
            )}
          </Card>
        </div>
      </div>
    </>
  )
}
