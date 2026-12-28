import { useMemo, useState } from 'react'
import { webApi } from '../../api'
import { chineseState, useAction } from '../../DesktopUI'
import { useFlowWatch } from '../../state/FlowWatchContext'
import {
  classifyLogEntry,
  elapsedDuration,
  formatDateTime,
  isDiagnosticNoise,
  MISSING,
  redact,
  summarizeLogMessage,
  type LogCategory,
} from '../../state/model'
import { Icon } from '../icons'
import { Badge, Card, ConnectionsTable, EmptyState, FactsList, fmtBytes, ReadBanner } from '../ui'

const CATEGORY_LABELS: Record<LogCategory, string> = {
  all: '全部事件',
  anomaly: '异常与错误',
  gateway: '网关运行',
  vpn: 'VPN 服务',
  device: '设备事件',
  diagnostic: '高级诊断',
}

async function downloadRedactedDiagnostics() {
  const bundle = await webApi.exportDiagnostics()
  const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = 'flowwatch-diagnostics-redacted.json'
  a.click()
  URL.revokeObjectURL(url)
}

export function RuntimeCenterPage() {
  const store = useFlowWatch()
  const ov = store.overview.data
  const logs = store.logs.data
  const [tab, setTab] = useState<'logs' | 'connections'>('logs')
  const [category, setCategory] = useState<LogCategory>('all')
  const [query, setQuery] = useState('')
  const diagAction = useAction(() => {})

  const allEntries = logs?.entries ?? []
  const noiseCount = allEntries.filter(isDiagnosticNoise).length
  const entries = useMemo(() => {
    const q = query.trim().toLowerCase()
    return allEntries.filter(entry => {
      const cats = classifyLogEntry(entry)
      if (category === 'all') {
        if (isDiagnosticNoise(entry)) return false
      } else if (!cats.includes(category)) {
        return false
      }
      if (!q) return true
      return `${entry.source} ${entry.message} ${entry.operation_id || ''}`.toLowerCase().includes(q)
    })
  }, [allEntries, category, query])

  const stopped = !!ov?.gateway?.state && ov.gateway.state !== 'running'
  const rawGroups = [
    ['Helper 标准输出', logs?.helper],
    ['Helper 错误输出', logs?.helper_err],
    ['Control 标准输出', logs?.control],
    ['Control 错误输出', logs?.control_err],
    ['Mihomo 日志', logs?.mihomo],
  ] as const

  const helperState = ov?.background_services?.helper
  const controlState = ov?.background_services?.control
  const diagNotices = logs?.diagnostic_notice_count ?? ov?.diagnostic_notice_count ?? noiseCount

  return (
    <>
      <ReadBanner
        error={store.logs.error || store.overview.error}
        loading={!logs && store.logs.loading}
        hasData={!!logs}
        lastUpdatedAt={store.logs.updatedAt}
        retry={() => { void store.refreshSlice('logs', { force: true }); void store.refreshSlice('overview', { force: true }) }}
      />
      {diagAction.feedback}

      <div className="fw-grid-12 fw-grid-equal">
        <div className="col-span-6">
          <Card title="后台服务状态与运行时间" subtitle="独立守护进程持续运行，前端刷新不会重启服务" className="fw-card-fill">
            <FactsList rows={[
              ['opensurge-helper', <Badge tone={helperState?.includes('run') ? 'ok' : 'warn'}>{chineseState(helperState)}</Badge>],
              ['opensurge-control', <Badge tone={controlState?.includes('run') ? 'ok' : 'warn'}>{chineseState(controlState)}</Badge>],
              ['Mihomo 数据面', <Badge tone={stopped ? 'warn' : ov?.gateway?.state === 'running' ? 'ok' : 'neutral'}>{stopped ? '已停止' : chineseState(ov?.gateway?.state)}</Badge>],
              ['持续运行时间', <span className="fw-mono">{stopped ? '网关未运行' : elapsedDuration(ov?.started_at)}</span>],
              ['Control RSS', <span className="fw-mono">{fmtBytes(ov?.host?.control_rss)}</span>],
              ['Mihomo RSS', <span className="fw-mono">{ov?.mihomo_rss !== undefined ? fmtBytes(ov.mihomo_rss) : (stopped ? '未运行' : MISSING)}</span>],
            ]} />
          </Card>
        </div>

        <div className="col-span-6">
          <Card title="主机资源与子系统健康" subtitle="本机主机总体负载（非 FlowWatch 独占）" className="fw-card-fill">
            <FactsList rows={[
              ['主机 CPU', <span className="fw-mono">{ov?.host?.cpu_percent === undefined ? MISSING : `${ov.host.cpu_percent.toFixed(1)}%`}</span>],
              ['主机内存', <span className="fw-mono">{fmtBytes(ov?.host?.memory_used_bytes)} / {fmtBytes(ov?.host?.memory_total_bytes)}</span>],
              ['系统盘可用', <span className="fw-mono">{fmtBytes(ov?.host?.disk_free)}</span>],
              ['VPN 出口状态', <Badge tone={ov?.vpn_state === 'effective' ? 'ok' : 'warn'}>{ov?.vpn_state_label || chineseState(ov?.vpn_state)}</Badge>],
              ['DNS 接管状态', <Badge tone={ov?.dns?.hijack ? 'ok' : 'neutral'}>{chineseState(ov?.dns?.state)}</Badge>],
              ['设备发现 / TUN', <span className="fw-mono">{store.deviceCounts.current_clients} 台 · {ov?.tun?.interface || '未确认'}</span>],
            ]} />
          </Card>
        </div>

        <div className="col-span-12">
          {diagNotices > 0 && category !== 'diagnostic' && (
            <div className="fw-banner fw-banner-info" style={{ marginTop: 0 }}>
              <Icon name="info" size={14} />
              <span>已自动将 <strong className="fw-mono">{diagNotices}</strong> 条 macOS 无害诊断提示（如 <code className="fw-mono">MallocStackLogging</code>）归类至“高级诊断”，不计入产品告警。</span>
              <button type="button" className="fw-btn fw-btn-sm" onClick={() => { setTab('logs'); setCategory('diagnostic') }}>
                查看高级诊断
              </button>
            </div>
          )}
          {logs?.file_errors?.map((err, i) => <div key={`fe-${i}`} className="fw-banner fw-banner-danger" role="alert">{redact(err)}</div>)}
          {logs?.errors?.map((err, i) => <div key={`e-${i}`} className="fw-banner fw-banner-warn" role="alert">{redact(err)}</div>)}

          <Card
            title={
              <>
                运行日志与连接诊断
                {(logs?.error_count ?? 0) > 0 && <Badge tone="danger">{logs?.error_count} 错误</Badge>}
                {(logs?.warning_count ?? 0) > 0 && <Badge tone="warn">{logs?.warning_count} 警告</Badge>}
              </>
            }
            action={
              <div className="fw-action-row">
                <button type="button" className="fw-btn fw-btn-sm" onClick={() => void store.refreshSlice('logs')}>
                  <Icon name="refresh" size={14} /> 刷新
                </button>
                <button type="button" className="fw-btn fw-btn-sm" disabled={diagAction.pending} onClick={() => void diagAction.run(downloadRedactedDiagnostics, '已导出脱敏诊断包。')}>
                  <Icon name="export" size={14} /> 导出脱敏诊断
                </button>
              </div>
            }
          >
            <div className="fw-tabs" role="tablist" aria-label="运行中心视图">
              <button type="button" role="tab" aria-selected={tab === 'logs'} onClick={() => setTab('logs')}>
                运行事件 ({entries.length})
              </button>
              <button type="button" role="tab" aria-selected={tab === 'connections'} onClick={() => setTab('connections')}>
                活跃连接 ({logs?.connections?.length ?? 0})
              </button>
            </div>

            {tab === 'connections' ? (
              <ConnectionsTable rows={logs?.connections} state={logs?.active_connections_state} reason={logs?.active_connections_reason} />
            ) : (
              <>
                <div className="fw-toolbar">
                  <div className="fw-seg" role="group" aria-label="日志分类">
                    {(['all', 'anomaly', 'gateway', 'vpn', 'device', 'diagnostic'] as const).map(cat => (
                      <button key={cat} type="button" aria-pressed={category === cat} onClick={() => setCategory(cat)}>
                        {CATEGORY_LABELS[cat]}
                      </button>
                    ))}
                  </div>
                  <label className="fw-search">
                    <Icon name="search" size={14} />
                    <input type="search" aria-label="搜索运行日志" placeholder="搜索日志关键字或操作 ID" value={query} onChange={e => setQuery(e.target.value)} />
                  </label>
                </div>

                {entries.length ? (
                  <div className="fw-log-list fw-log-scroll">
                    {entries.slice(0, 120).map((entry, idx) => (
                      <details key={`${entry.source}-${entry.operation_id || ''}-${idx}`} className="fw-log-item">
                        <summary>
                          <span className="fw-mono fw-log-time">{entry.timestamp ? formatDateTime(entry.timestamp) : '—'}</span>
                          <Badge tone={entry.level === 'error' ? 'danger' : entry.level === 'warn' ? 'warn' : isDiagnosticNoise(entry) ? 'info' : 'neutral'}>
                            {isDiagnosticNoise(entry) ? '诊断' : entry.level === 'error' ? '错误' : entry.level === 'warn' ? '警告' : '信息'}
                          </Badge>
                          <span className="fw-chip">{entry.source}{entry.stream === 'stderr' ? ' · err' : ''}</span>
                          <span className="fw-log-summary">{summarizeLogMessage(entry.message)}</span>
                        </summary>
                        <div className="fw-log-detail">
                          {entry.operation_id && <div className="fw-sub fw-mono" style={{ marginBottom: 4 }}>操作 ID：{entry.operation_id}</div>}
                          <pre className="fw-pre">{redact(entry.message)}</pre>
                        </div>
                      </details>
                    ))}
                  </div>
                ) : (
                  <EmptyState title="当前分类没有匹配记录" description="请切换事件分类或清空搜索关键词。" />
                )}

                <details className="fw-fold" style={{ marginTop: 14 }}>
                  <summary>原始日志诊断视图（保留完整证据，已脱敏凭据）</summary>
                  <div className="fw-grid-12" style={{ marginTop: 10 }}>
                    {rawGroups.map(([title, lines]) => (
                      <div key={title} className="col-span-6">
                        <Card title={title}>
                          {lines?.length ? <pre className="fw-pre" tabIndex={0}>{lines.map(redact).join('\n')}</pre> : <EmptyState title="暂无内容" />}
                        </Card>
                      </div>
                    ))}
                  </div>
                </details>
              </>
            )}
          </Card>
        </div>
      </div>
    </>
  )
}
