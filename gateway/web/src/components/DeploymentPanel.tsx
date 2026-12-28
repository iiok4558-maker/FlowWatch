import { RouterAuthModal } from './RouterAuthModal'
import { formatRate } from '../trafficFormat'
import { useEffect, useRef, useState } from 'react'
import { RequestError, webApi, type Deployment, type DeploymentAction } from '../api'
import type { WebOverview } from '../types'
import { chineseState, useVisiblePoll } from '../DesktopUI'

const actionLabels: Record<DeploymentAction, string> = {
  preview: '预览配置',
  deploy: '部署',
  restore: '解除部署',
  migrate: '迁移历史配置快照',
  cancel_drain: '取消解除并恢复部署',
  reconcile: '重新核验',
  confirm_restored: '确认并归档恢复',
}

function readable(text?: string) {
  return text && !/legacy|\.json/i.test(text) ? text : ''
}

function stateLabel(data?: Deployment) {
  if (!data) return '读取中'
  switch (data.deployment_state || data.machine_state || data.phase) {
    case 'deploying': return '部署中'
    case 'deployed': return '已部署'
    case 'draining': return '解除中'
    case 'pending_verification': return '待核验'
    case 'recovery_required': return '异常待恢复'
    case 'undeployed': return '未部署'
  }
  if (data.phase === 'draining') return '解除中'
  if (data.needs_migration || data.phase === 'legacy' || data.phase === 'migration_required') return '待迁移'
  if (data.phase === 'deployed' || data.state === '已部署' || data.state === '统一 DHCP') return '已部署'
  if (data.can_restore ?? data.canRestore) return '待恢复'
  return '未部署'
}

export function DeploymentPanel({ overview }: { overview?: WebOverview }) {
  const [data, setData] = useState<Deployment>()
  const [progress, setProgress] = useState<Deployment>()
  const [pending, setPending] = useState<DeploymentAction>()
  const [confirm, setConfirm] = useState<'restore' | 'confirm_restored'>()
  const [authAction, setAuthAction] = useState<DeploymentAction>()
  const [error, setError] = useState('')
  const [revision, setRevision] = useState(0)
  const [readFailed, setReadFailed] = useState('')
  const generation = useRef(0)
  const locked = useRef(false)
  const pollAbort = useRef<AbortController | undefined>(undefined)
  const actionAbort = useRef<AbortController | undefined>(undefined)
  useEffect(() => () => {
    pollAbort.current?.abort()
    actionAbort.current?.abort()
  }, [])

  const canRestore = data?.can_restore ?? data?.canRestore
  const canCancelDrain = data?.can_cancel_drain ?? data?.canCancelDrain
  const canReconcile = data?.can_reconcile ?? data?.canReconcile
  const canConfirmRestore = data?.can_confirm_restore ?? data?.canConfirmRestore
  const migration = data?.needs_migration || data?.phase === 'legacy' || data?.phase === 'migration_required'
  const label = stateLabel(data)
  const deployed = label === '已部署'
  const draining = label === '解除中'
  const abnormal = label === '异常待恢复' || label === '待核验' || label === '待迁移'
  const busy = !!data && (label === '部署中' || (!data.state && !!data.current_step) || ['busy', 'deploying', 'restoring', 'undeploying'].includes(data.phase || '') || ['部署中'].includes(data.state))
  const counts = overview?.devices
  const gwLabel = data?.gateway_state_label || overview?.gateway_state_label || chineseState(data?.gateway_state || overview?.gateway?.state)
  const vpnLabel = data?.vpn_state_label || overview?.vpn_state_label || (overview?.active_provider ? `${overview.active_provider.name || overview.active_provider.kind || 'VPN 服务'}（${chineseState(overview.active_provider.state)}）` : '未生效')
  const ready = label === '未部署' && !migration
  const live = overview?.live
  const rate = (value?: number) => overview?.gateway?.state === 'stopped' ? '已停止' : value == null ? '—' : formatRate(value)
  const pendingClients = data?.pending_lease_clients ?? data?.legacy_clients ?? []

  useVisiblePoll(async () => {
    pollAbort.current?.abort()
    const controller = new AbortController()
    pollAbort.current = controller
    const id = generation.current
    try {
      const next = await webApi.deployment(controller.signal)
      if (id !== generation.current || controller.signal.aborted) return
      if (pending) {
        if (next.phase === 'busy') setProgress(next)
        return
      }
      setReadFailed('')
      setData(next)
    } catch (e) {
      if (controller.signal.aborted || pending || id !== generation.current) return
      if (e instanceof DOMException && e.name === 'AbortError') return
      setReadFailed(readable(e instanceof Error ? e.message : '') || '无法读取部署状态')
      setData(undefined)
    }
  }, busy || pending || draining ? 2000 : 8000, revision, !confirm && !authAction, !!data || !!readFailed)

  async function run(action: DeploymentAction, authorized = false) {
    if (locked.current || busy || !data) return
    setConfirm(undefined)
    setError('')
    if (!authorized && action !== 'deploy' && (data.auth_required || data.blocker_code === 'router_auth_required')) {
      setAuthAction(action)
      return
    }
    locked.current = true
    generation.current++
    setProgress(undefined)
    setPending(action)
    pollAbort.current?.abort()
    actionAbort.current?.abort()
    const controller = new AbortController()
    actionAbort.current = controller
    try {
      const opKey = action === 'deploy' || action === 'restore' || action === 'cancel_drain'
        ? (globalThis.crypto?.randomUUID?.() ?? undefined)
        : undefined
      const next = await webApi.changeDeployment(action, opKey, controller.signal)
      if (controller.signal.aborted) return
      setData(next)
    } catch (e) {
      if (controller.signal.aborted || (e instanceof DOMException && e.name === 'AbortError')) return
      if (e instanceof RequestError && e.code === 'router_auth_required') {
        setAuthAction(action)
        return
      }
      const msg = readable(e instanceof Error ? e.message : '') || '操作结果未确认，请核对最新状态。'
      setError(msg)
      // Refresh authoritative state instead of wiping blindly on conflict errors.
      try {
        const refreshed = await webApi.deployment(controller.signal)
        if (!controller.signal.aborted && actionAbort.current === controller) setData(refreshed)
      } catch {
        if (!controller.signal.aborted && actionAbort.current === controller) setData(undefined)
      }
    } finally {
      if (actionAbort.current === controller) {
        actionAbort.current = undefined
        generation.current++
        locked.current = false
        setPending(undefined)
      }
    }
  }

  return <section className="fw-panel fw-hero" aria-label="一键部署">
    <div className="fw-hero-top">
      <div>
        <div className="fw-hero-label">{migration ? '待迁移' : label}</div>
        {ready && !busy && !pending && <>
          <h2>开启家庭智能网关</h2>
          <p>自动为家庭设备启用智能分流，无需逐台设置。</p>
          {['国内直连', '国外 VPN', '新设备自动加入'].map(item => <span key={item} className="fw-chip">{item}</span>)}
        </>}
        {draining && <h2>正在恢复原有网络</h2>}
      </div>
      <div className="fw-deployment-actions">
        {pending || busy ? (
          <span role="status" className="fw-busy">
            {pending ? progress?.current_step || `正在${actionLabels[pending]}` : data?.current_step || '正在更新部署'}…
            <progress max={100} value={pending ? progress?.progress : data?.progress} />
          </span>
        ) : confirm ? (
          <div role="alertdialog" aria-label="确认网络变更" aria-describedby="restore-warning">
            <button onClick={() => { setConfirm(undefined); setRevision(n => n + 1) }}>取消</button>
            <button className="fw-primary" onClick={() => run(confirm)}>
              {confirm === 'confirm_restored' ? '确认归档并完成恢复' : '确认解除'}
            </button>
          </div>
        ) : migration ? (
          <button className="fw-primary" disabled={data?.migration_available === false} onClick={() => run('migrate')}>迁移历史配置快照</button>
        ) : draining ? (
          <>
            {canReconcile && <button className="fw-primary" onClick={() => run('reconcile')}>重新核验</button>}
            {canCancelDrain && <button onClick={() => run('cancel_drain')}>取消解除并恢复部署</button>}
          </>
        ) : abnormal ? (
          <>
            {canConfirmRestore && <button className="fw-primary" onClick={() => setConfirm('confirm_restored')}>确认并归档恢复</button>}
            {canReconcile && <button className={canConfirmRestore ? undefined : 'fw-primary'} onClick={() => run('reconcile')}>重新核验</button>}
            {canCancelDrain && <button onClick={() => run('cancel_drain')}>取消解除并恢复部署</button>}
            {canRestore && !canConfirmRestore && !confirm && <button onClick={() => setConfirm('restore')}>继续解除</button>}
          </>
        ) : deployed || canRestore ? (
          <button disabled={!canRestore} onClick={() => { generation.current++; setError(''); setConfirm('restore') }}>解除部署</button>
        ) : (
          <button className="fw-primary" disabled={!data} onClick={() => run('deploy')}>一键部署</button>
        )}
      </div>
    </div>
    {authAction && <RouterAuthModal router={{ ...data, router_ip: data?.router_ip || data?.router || overview?.router }}
      cancel={() => setAuthAction(undefined)} resume={() => { setAuthAction(undefined); void run(authAction, true) }} />}
    {data ? <>
      {deployed && <div className="fw-hero-metrics">
        <div><span>网关服务</span><strong>{gwLabel}</strong></div>
        <div><span>VPN 出口</span><strong>{vpnLabel}</strong></div>
        <div><span>已接入设备</span><strong>{counts?.enrolled ?? '—'}</strong></div>
        <div><span>智能分流</span><strong>{counts?.smart_split ?? '—'}</strong></div>
        <div><span>等待生效</span><strong>{counts?.awaiting_network ?? '—'}</strong></div>
        <div><span>失败设备</span><strong>{counts?.failed ?? '—'}</strong></div>
        <div><span>IPv4 状态</span><strong>{data.ipv4_status || '—'}</strong></div>
        <div><span>IPv6 状态</span><strong>{data.ipv6_status_report?.label || overview?.ipv6_status_report?.label || data.ipv6_status || '—'}</strong></div>
        <div><span>最近部署</span><strong>{(data.last_deployed_at || data.deployed_at) ? new Date(data.last_deployed_at || data.deployed_at!).toLocaleString('zh-CN') : '—'}</strong></div>
        <div><span>实时下载/上传</span><strong>{rate(live?.download)} / {rate(live?.upload)}</strong></div>
      </div>}
      {deployed && (data.first_deployed_at || data.router_verified_at || data.updated_at) && (
        <p className="fw-sub">
          {data.first_deployed_at ? `首次部署 ${new Date(data.first_deployed_at).toLocaleString('zh-CN')}` : ''}
          {data.router_verified_at ? ` · 最近核验 ${new Date(data.router_verified_at).toLocaleString('zh-CN')}` : ''}
          {data.updated_at ? ` · 配置更新 ${new Date(data.updated_at).toLocaleString('zh-CN')}` : ''}
        </p>
      )}
      {!pending && !busy && !deployed && (!ready || data.blocker_reason) && <p className="fw-hero-msg" role="status">{readable(data.blocker_reason) || (migration ? '历史配置需要迁移后才能核验。' : readable(data.message) || data.blocker_code)}</p>}
      {!pending && !busy && draining && (
        <div className="fw-sub">
          <p>已停止新增设备配置 · 当前等待 DHCP 更新设备数量：{'pending_lease_clients' in data || 'legacy_clients' in data ? pendingClients.length : '—'} · {canConfirmRestore ? '可安全完成恢复' : '尚未确认可安全完成'}</p>
          {canConfirmRestore && !confirm && <button onClick={() => setConfirm('confirm_restored')}>确认并归档恢复</button>}
          {data.auto_drain_active ? '后台正在自动推进续租核验，无需重复点击或停留页面。' : '自动推进已暂停，请重新核验路由器状态。'}
          {data.next_step && ` 下一步：${readable(data.next_step)}`}
        </div>
      )}
      {!pending && !busy && data.next_step && !draining && abnormal && <p className="fw-sub">建议操作：{readable(data.next_step)}</p>}

      {confirm && (
        <div id="restore-warning" className="fw-notice warn">
          <strong>{confirm === 'confirm_restored' ? '核验显示现网已恢复原始配置，确认归档旧快照并标记为未部署' : '发起一键解除（后台将先恢复主路由默认网关并保护保留地址，待旧租约安全释放后再收尾）'}，是否继续？</strong>
        </div>
      )}

      {!deployed && data.reconciliation && (
        <div className="fw-notice">
          <strong>最近核验结果</strong>：{data.reconciliation.diffs?.length ? data.reconciliation.diffs.join('；') : canConfirmRestore ? '已核验恢复条件。' : '尚未确认完整恢复。'}
        </div>
      )}

    </> : (
      <div className="fw-sub">
        {readFailed ? `${readFailed}，正在自动重试。` : '正在读取部署状态…'}
        {readFailed && <button onClick={() => { setReadFailed(''); setRevision(n => n + 1) }}>重新读取</button>}
      </div>
    )}
    {error && <div className="fw-notice warn" role="alert">{error}</div>}
  </section>
}
