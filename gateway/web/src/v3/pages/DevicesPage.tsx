import { useMemo, useState } from 'react'
import { webApi } from '../../api'
import { useAction } from '../../DesktopUI'
import { useFlowWatch } from '../../state/FlowWatchContext'
import {
  deviceConfirmed,
  deviceGroupOf,
  deviceLabel,
  deviceToggleChecked,
  getDeviceDimensions,
  isDeviceMutable,
  isOrdinaryDevice,
  MISSING,
  redact,
} from '../../state/model'
import type { BatchProxyResult, WebDevice } from '../../types'
import { DeviceTypeIcon, Icon } from '../icons'
import { Badge, Card, ConfirmDialog, EmptyState, fmtBytes, fmtRate, ReadBanner } from '../ui'

type GroupTab = 'current' | 'history' | 'identity_pending' | 'protected' | 'all'
type SortKey = 'default' | 'name' | 'usage' | 'download_rate'

function batchSummary(res: BatchProxyResult): string {
  const parts = [`已生效 ${res.effective} 台`, `等待生效 ${res.pending} 台`, `失败 ${res.failed} 台`]
  if (res.aborted) parts.push(`未执行 ${res.not_executed ?? 0} 台（需要恢复策略）`)
  if (res.failed) {
    for (const item of res.results ?? []) {
      const st = item.result_state ?? item.status
      if (st === 'failed' || (!st && (item.error || item.reason))) {
        parts.push(`${redact(item.name || item.id)}：${redact(item.error || item.reason || '原因未知')}`)
      }
    }
  }
  return parts.join(' · ')
}

export function DevicesPage() {
  const store = useFlowWatch()
  const rows = store.deviceList
  const counts = store.deviceCounts
  const mutable = !!store.devices.data && !store.devices.error && store.devices.data.policy_mutable === true
  const blockedReason = store.devices.data?.policy_blocked_reason || (!store.devices.data ? undefined : store.devices.error ? '设备状态刷新失败，暂时禁用策略修改。' : store.devices.data.policy_mutable === undefined ? '策略修改权限未确认，已按只读处理。' : undefined)
  const defaultPolicy = store.devices.data?.default_policy

  const [tab, setTab] = useState<GroupTab>('current')
  const [query, setQuery] = useState('')
  const [sort, setSort] = useState<SortKey>('default')
  const [selected, setSelected] = useState<Set<string>>(() => new Set())
  const [editingId, setEditingId] = useState<string>()
  const [confirmBatch, setConfirmBatch] = useState<'all_on' | 'all_off' | 'sel_on_reset'>()

  const action = useAction(() => { void store.refreshAfterPolicyChange() })
  const renameAction = useAction(() => { void store.refreshAfterRename() }, '修改名称失败，请重试。')

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase()
    const list = rows.filter(d => {
      if (tab !== 'all' && deviceGroupOf(d) !== tab) return false
      if (!q) return true
      return [d.alias, d.name, d.vendor, d.device_type, d.ip, d.mac, ...(d.ipv6 || [])].join(' ').toLowerCase().includes(q)
    })
    if (sort === 'name') return [...list].sort((a, b) => deviceLabel(a).localeCompare(deviceLabel(b), 'zh-CN'))
    if (sort === 'usage') return [...list].sort((a, b) => (b.traffic?.total ?? -1) - (a.traffic?.total ?? -1))
    if (sort === 'download_rate') return [...list].sort((a, b) => (b.live?.download ?? -1) - (a.live?.download ?? -1))
    return list
  }, [rows, tab, query, sort])

  const selectable = useMemo(() => visible.filter(d => isDeviceMutable(d, mutable)), [visible, mutable])
  const chosen = useMemo(() => selectable.filter(d => d.id && selected.has(d.id)), [selectable, selected])
  const manageableCount = useMemo(() => rows.filter(d => isDeviceMutable(d, mutable)).length, [rows, mutable])

  function runRename(id: string, nextAlias: string) {
    void renameAction.run(async () => {
      await webApi.alias(id, nextAlias.trim())
      setEditingId(undefined)
    }, nextAlias.trim() ? '设备名称已保存并同步全站。' : '已恢复自动识别名称。')
  }

  function runToggle(d: WebDevice) {
    if (!d.id || !isDeviceMutable(d, mutable)) return
    const checked = deviceToggleChecked(d, defaultPolicy)
    void action.run(async () => {
      const res = await webApi.proxy(d.id!, !checked, { ip: d.ip, mac: d.mac, name: d.name })
      if (!res.ok) throw new Error('Proxy update failed')
      return res
    }, res => (res.result_state ? res.result_state === 'pending' : !deviceConfirmed(d))
      ? `${deviceLabel(d)} 分流偏好已保存，等待生效。`
      : res.enabled ? `${deviceLabel(d)} 已切换为 VPN 智能分流。` : `${deviceLabel(d)} 已切换为手动直连例外。`)
  }

  function runBatch(op: 'sel_on' | 'sel_off' | 'all_on' | 'all_off', confirmed = false) {
    if (!mutable) return
    const all = op === 'all_on' || op === 'all_off'
    const enabled = op === 'sel_on' || op === 'all_on'
    const hasManualDirectSelected = op === 'sel_on' && chosen.some(d => d.policy_source === 'MANUAL_DIRECT')
    if (all && enabled && !confirmed) {
      setConfirmBatch('all_on')
      return
    }
    if (all && !enabled && !confirmed) {
      setConfirmBatch('all_off')
      return
    }
    if (hasManualDirectSelected && !confirmed) {
      setConfirmBatch('sel_on_reset')
      return
    }
    setConfirmBatch(undefined)
    void action.run(() => webApi.batchProxy({
      enabled,
      all,
      device_ids: all ? undefined : chosen.map(d => d.id!),
      ...(confirmed && enabled ? { reset_exceptions: true } : {}),
    }), batchSummary)
  }

  const allChecked = selectable.length > 0 && chosen.length === selectable.length

  function toggleSelected(id: string, checked: boolean) {
    setSelected(prev => {
      const next = new Set(prev)
      if (checked) next.add(id)
      else next.delete(id)
      return next
    })
  }

  return (
    <>
      <ReadBanner
        error={store.devices.error}
        loading={!store.devices.data && store.devices.loading}
        hasData={!!store.devices.data}
        lastUpdatedAt={store.devices.updatedAt}
        retry={() => void store.refreshSlice('devices', { force: true })}
      />
      {!mutable && blockedReason && (
        <div className="fw-banner fw-banner-warn" role="status">
          <Icon name="alertTriangle" size={16} />
          <span>{blockedReason}</span>
        </div>
      )}
      {action.feedback}
      {renameAction.feedback}

      <div className="fw-kpi-row">
        <div className="fw-kpi"><span>在线终端</span><strong className="fw-mono">{counts.online_confirmed}</strong></div>
        <div className="fw-kpi"><span>VPN 智能分流</span><strong className="fw-mono">{counts.smart_split}</strong></div>
        <div className="fw-kpi"><span>手动直连例外</span><strong className="fw-mono">{counts.manual_direct}</strong></div>
        <div className="fw-kpi"><span>等待联网 / 续租</span><strong className="fw-mono">{counts.awaiting_network}</strong></div>
        <div className="fw-kpi"><span>执行失败</span><strong className="fw-mono">{counts.failed}</strong></div>
      </div>

      <Card
        title="终端设备列表"
        subtitle="新设备默认自动进入智能分流；点击设备名称打开右侧详情抽屉"
        action={
          <button type="button" className="fw-btn fw-btn-sm" onClick={() => void store.refreshSlice('devices')}>
            <Icon name="refresh" size={14} /> 刷新
          </button>
        }
      >
        <div className="fw-tabs" role="tablist" aria-label="设备分组">
          {([
            ['current', `当前设备 (${counts.current_clients})`],
            ['history', `历史离线 (${counts.history_offline})`],
            ['identity_pending', `身份待核验 (${counts.identity_pending})`],
            ['protected', `受保护 (${counts.protected_count})`],
            ['all', `全部 (${counts.total_records})`],
          ] as const).map(([key, label]) => (
            <button key={key} type="button" role="tab" aria-selected={tab === key} onClick={() => setTab(key)}>
              {label}
            </button>
          ))}
        </div>

        {/* 搜索与排序工具栏 */}
        <div className="fw-toolbar">
          <label className="fw-search">
            <Icon name="search" size={14} />
            <input
              type="search"
              placeholder="搜索设备名称、厂商、IP 或 MAC"
              aria-label="搜索设备"
              value={query}
              onChange={e => setQuery(e.target.value)}
            />
          </label>
          <select aria-label="设备排序" value={sort} onChange={e => setSort(e.target.value as SortKey)}>
            <option value="default">默认排序</option>
            <option value="name">按名称</option>
            <option value="usage">按 24h 用量</option>
            <option value="download_rate">按实时下载</option>
          </select>
          <span className="fw-toolbar-count fw-mono">显示 {visible.length} 台</span>
        </div>

        {/* 独立批量操作区域 */}
        <div className="fw-batch-strip" aria-label="批量策略操作">
          <div className="fw-batch-meta">
            {chosen.length > 0 ? (
              <strong>已选择 {chosen.length} 台设备</strong>
            ) : (
              <span className="fw-sub">批量操作（勾选设备可精准控制，全局操作会弹确认框）：</span>
            )}
          </div>
          <div className="fw-action-row">
            {chosen.length > 0 && (
              <>
                <button type="button" className="fw-btn fw-btn-primary fw-btn-sm" disabled={!mutable || action.pending} onClick={() => runBatch('sel_on')}>
                  所选开启智能分流
                </button>
                <button type="button" className="fw-btn fw-btn-sm" disabled={!mutable || action.pending} onClick={() => runBatch('sel_off')}>
                  所选设备切换直连
                </button>
                <button type="button" className="fw-btn fw-btn-ghost fw-btn-sm" onClick={() => setSelected(new Set())}>
                  取消选择
                </button>
              </>
            )}
            <button
              type="button"
              className="fw-btn fw-btn-sm"
              disabled={!mutable || action.pending || manageableCount === 0}
              onClick={() => runBatch('all_on')}
            >
              全部开启默认分流
            </button>
            <button
              type="button"
              className="fw-btn fw-btn-danger-outline fw-btn-sm"
              disabled={!mutable || action.pending || manageableCount === 0}
              onClick={() => runBatch('all_off')}
            >
              全部设备切换直连
            </button>
          </div>
        </div>

        {visible.length ? (
          <>
            <div className="fw-table-wrap fw-dev-table-desktop">
              <table className="fw-table">
                <thead>
                  <tr>
                    <th style={{ width: 34 }}>
                      <input
                        type="checkbox"
                        aria-label="全选当前结果"
                        disabled={!selectable.length}
                        checked={allChecked}
                        onChange={e => setSelected(e.target.checked ? new Set(selectable.map(d => d.id!)) : new Set())}
                      />
                    </th>
                    <th>设备 / IP · MAC</th>
                    <th className="center">状态</th>
                    <th className="center">智能分流</th>
                    <th className="center">实时下载</th>
                    <th className="center">实时上传</th>
                    <th className="center">24h 总流量</th>
                    <th className="center">操作</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((d: WebDevice) => {
                    const dims = getDeviceDimensions(d, { policyMutable: mutable, defaultPolicy })
                    const canSelect = isDeviceMutable(d, mutable)
                    const checked = deviceToggleChecked(d, defaultPolicy)
                    const isEditing = editingId === d.id && !!d.id && isOrdinaryDevice(d)
                    const isConflict = d.role === 'identity_conflict' || dims.effective.code === 'identity_pending'
                    return (
                      <tr key={d.id || d.mac || d.ip}>
                        <td>
                          {canSelect && (
                            <input
                              type="checkbox"
                              aria-label={`选择 ${deviceLabel(d)}`}
                              checked={selected.has(d.id!)}
                              onChange={e => toggleSelected(d.id!, e.target.checked)}
                            />
                          )}
                        </td>
                        <th scope="row">
                          {isEditing ? (
                            <form className="fw-inline-edit" onSubmit={e => {
                              e.preventDefault()
                              runRename(d.id!, String(new FormData(e.currentTarget).get('alias') ?? ''))
                            }}>
                              <input
                                autoFocus
                                aria-label="新设备名称"
                                name="alias"
                                maxLength={48}
                                defaultValue={d.alias || d.name || ''}
                                onKeyDown={e => { if (e.key === 'Escape') setEditingId(undefined) }}
                              />
                              <button type="submit" className="fw-btn fw-btn-primary fw-btn-sm" disabled={renameAction.pending}>保存</button>
                              <button type="button" className="fw-btn fw-btn-sm" onClick={() => setEditingId(undefined)}>取消</button>
                              {d.alias && (
                                <button type="button" className="fw-btn fw-btn-sm" disabled={renameAction.pending} onClick={() => runRename(d.id!, '')}>
                                  恢复
                                </button>
                              )}
                            </form>
                          ) : (
                            <div className="fw-cell-main">
                              <button
                                type="button"
                                className="fw-dev-link"
                                disabled={!d.id}
                                onClick={() => d.id && store.openDeviceDrawer(d.id)}
                              >
                                <DeviceTypeIcon type={d.device_type} role={d.role} size={16} />
                                <span>{deviceLabel(d)}</span>
                              </button>
                              {d.same_name_count && d.same_name_count > 1 && (
                                <span className="fw-chip" title="同名设备已按 MAC 严格区分">同名 ×{d.same_name_count}</span>
                              )}
                              {isOrdinaryDevice(d) && d.id && d.mac && (
                                <button
                                  type="button"
                                  className="fw-icon-btn"
                                  aria-label={`编辑设备名称 ${deviceLabel(d)}`}
                                  disabled={renameAction.pending}
                                  onClick={() => setEditingId(d.id)}
                                >
                                  <Icon name="edit" size={13} />
                                </button>
                              )}
                            </div>
                          )}
                          <small className="fw-mono fw-dev-meta">
                            {d.ip || MISSING} · {d.mac || MISSING}
                            {d.vendor ? ` · ${d.vendor}` : ''}
                          </small>
                        </th>
                        <td className="center">
                          <div className="fw-status-stack">
                            <Badge tone={isConflict ? 'warn' : dims.presence.tone}>
                              {isConflict ? '身份待核验' : dims.presence.label}
                            </Badge>
                            <small>{dims.effective.label}</small>
                          </div>
                        </td>
                        <td className="center">
                          {canSelect ? (
                            <div className="fw-status-stack">
                              <button
                                type="button"
                                role="switch"
                                className={`fw-switch fw-switch-prominent ${checked ? 'is-on' : 'is-off'}`}
                                aria-label={`${deviceLabel(d)} 智能分流`}
                                aria-checked={checked}
                                disabled={action.pending}
                                onClick={() => runToggle(d)}
                              >
                                <i aria-hidden="true" />
                                <span>{checked ? '智能分流' : '直连'}</span>
                              </button>
                            </div>
                          ) : (
                            <Badge tone={dims.policy.tone} dot={false}>{dims.policy.label}</Badge>
                          )}
                        </td>
                        <td className="center fw-mono">{d.live ? fmtRate(d.live.download) : '—'}</td>
                        <td className="center fw-mono">{d.live ? fmtRate(d.live.upload) : '—'}</td>
                        <td className="center fw-mono">{fmtBytes(d.traffic?.total)}</td>
                        <td className="center">
                          <button
                            type="button"
                            className="fw-btn fw-btn-sm"
                            disabled={!d.id}
                            onClick={() => d.id && store.openDeviceDrawer(d.id)}
                          >
                            详情
                          </button>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
            <div className="fw-dev-cards" aria-label="移动端设备摘要列表">
              {visible.map((d: WebDevice) => {
                const dims = getDeviceDimensions(d, { policyMutable: mutable, defaultPolicy })
                return (
                  <div key={`m-${d.id || d.mac || d.ip}`} className="fw-dev-card">
                    <div className="fw-dev-card-row">
                      <button type="button" className="fw-dev-link" disabled={!d.id} onClick={() => d.id && store.openDeviceDrawer(d.id)}>
                        <DeviceTypeIcon type={d.device_type} role={d.role} size={16} />
                        <span>{deviceLabel(d)}</span>
                      </button>
                      <Badge tone={dims.presence.tone}>{dims.presence.label}</Badge>
                    </div>
                    <div className="fw-dev-card-row">
                      <div className="fw-action-row" style={{ gap: 6 }}>
                        <Badge tone={dims.policy.tone} dot={false}>{dims.policy.label}</Badge>
                        <Badge tone={dims.effective.tone}>{dims.effective.label}</Badge>
                      </div>
                      <button type="button" className="fw-btn fw-btn-sm" disabled={!d.id} onClick={() => d.id && store.openDeviceDrawer(d.id)}>
                        详情
                      </button>
                    </div>
                  </div>
                )
              })}
            </div>
          </>
        ) : (
          <EmptyState title="当前分组没有匹配设备" description="请切换设备分组页签，或清空搜索关键词。" />
        )}
      </Card>

      {confirmBatch === 'all_on' && (
        <ConfirmDialog
          title="确认重置所有手动直连例外？"
          description={`将对全局全部 ${manageableCount} 台可管理普通设备生效（不受当前搜索或分组筛选限制），重置所有手动直连（DIRECT）例外并恢复默认 VPN 智能分流。路由器、Mesh 与本机网关保持保护。`}
          confirmLabel="确认全部开启"
          busy={action.pending}
          onCancel={() => setConfirmBatch(undefined)}
          onConfirm={() => runBatch('all_on', true)}
        />
      )}
      {confirmBatch === 'all_off' && (
        <ConfirmDialog
          title="确认全部设备切换直连？"
          description={`将对全局全部 ${manageableCount} 台可管理普通设备生效（当前筛选/搜索不会限制范围）。切换后这些设备的 VPN 智能分流将暂停，全部走 DIRECT 直连；基础设施保持保护，可随时通过“全部开启默认分流”恢复。`}
          confirmLabel="确认全部切换直连"
          danger
          busy={action.pending}
          onCancel={() => setConfirmBatch(undefined)}
          onConfirm={() => runBatch('all_off', true)}
        />
      )}
      {confirmBatch === 'sel_on_reset' && (
        <ConfirmDialog
          title="所选设备包含手动直连例外"
          description={`已选的 ${chosen.length} 台设备中存在手动直连（DIRECT）例外，继续开启将重置其例外并恢复默认智能分流。`}
          confirmLabel="确认开启所选"
          busy={action.pending}
          onCancel={() => setConfirmBatch(undefined)}
          onConfirm={() => runBatch('sel_on', true)}
        />
      )}
    </>
  )
}
