import { useState } from 'react'
import { type DeploymentAction } from '../../api'
import { RouterAuthModal } from '../../components/RouterAuthModal'
import { chineseState } from '../../DesktopUI'
import { useFlowWatch } from '../../state/FlowWatchContext'
import { formatDateTime, MISSING, redact } from '../../state/model'
import { Icon } from '../icons'
import { Badge, Card, ConfirmDialog, FactsList, ReadBanner } from '../ui'

const ACTION_LABELS: Record<DeploymentAction, string> = {
  preview: '读取配置预览',
  deploy: '一键部署',
  restore: '一键解除',
  migrate: '迁移历史快照',
  cancel_drain: '取消解除并恢复',
  reconcile: '重新核验',
  confirm_restored: '确认归档恢复',
}

const FIRST_DEPLOY_STEPS = [
  '检测当前网络',
  '自动识别主路由',
  '输入路由器密码',
  '可选钥匙串',
  '读取原始配置',
  '展示部署预览',
  '一键部署',
  '自动核验',
  '启动自动分流',
  '展示最终结果',
]

export function GatewayManagement() {
  const store = useFlowWatch()
  const data = store.deployment.data
  const ov = store.overview.data
  const settings = store.settings.data
  const prov = store.providers.data
  const status = store.deploymentStatus
  const router = store.routerInfo
  const counts = store.deviceCounts
  const pending = store.deploymentPending
  const previewInfo = store.deploymentPreview
  const authIntent = store.deploymentAuthIntent

  const [confirmKind, setConfirmKind] = useState<'restore' | 'confirm_restored' | 'deploy_all'>()
  const [error, setError] = useState('')
  const [feedback, setFeedback] = useState('')

  const canRestore = data?.can_restore ?? data?.canRestore
  const canCancelDrain = data?.can_cancel_drain ?? data?.canCancelDrain
  const canReconcile = data?.can_reconcile ?? data?.canReconcile
  const canConfirmRestore = data?.can_confirm_restore ?? data?.canConfirmRestore
  const pendingClients = status.pendingClients
  const disabledByReadError = (store.deployment.error || !data) && !pending
  const readyToDeploy = status.code === 'undeployed' && !status.needsMigration
  const isDeployedFamily = ['deployed', 'awaiting_clients', 'partial_effective'].includes(status.code)
  const isDraining = status.code === 'draining'
  const isError = status.code === 'deploy_error' || status.code === 'restore_error'
  const keychainSaved = !!(router.keychain_saved || router.router_auth_mode === 'keychain')
  const sessionAuthed = router.router_auth_mode === 'session'
  const routerAuthed = sessionAuthed || router.router_auth_mode === 'keychain' || data?.auth_required === false
  const effectiveProvider = prov?.effective_provider ?? ov?.active_provider
  const dnsState = settings?.dns?.state || ov?.dns?.state

  async function execute(action: DeploymentAction, enableAllAfterDeploy = false, authorized = false, operationId?: string) {
    setConfirmKind(undefined)
    setError('')
    setFeedback('')
    const res = await store.runDeploymentAction({ action, enableAllAfterDeploy, operationId }, authorized)
    if (res.error) setError(res.error)
    if (res.message) setFeedback(res.message)
  }

  function stepState(index: number): { kind: 'done' | 'active' | 'skipped' | 'todo'; note?: string } {
    const netDetected = !!ov?.gateway?.lan_ip || !!data?.gateway
    const routerFound = !!router.router_ip
    const previewed = !!previewInfo && !!store.deploymentPreviewAt
    const deployedDone = isDeployedFamily

    switch (index) {
      case 0: return netDetected ? { kind: 'done' } : { kind: 'active' }
      case 1: return routerFound ? { kind: 'done' } : { kind: netDetected ? 'active' : 'todo' }
      case 2: return routerAuthed ? { kind: 'done' } : { kind: routerFound ? 'active' : 'todo' }
      case 3:
        if (keychainSaved) return { kind: 'done', note: '已保存' }
        if (sessionAuthed) return { kind: 'skipped', note: '仅本次授权' }
        return { kind: 'todo', note: '可跳过' }
      case 4:
      case 5:
        if (previewed) return { kind: 'done' }
        return { kind: routerAuthed ? 'active' : 'todo' }
      case 6:
        if (deployedDone) return { kind: 'done' }
        if (pending === 'deploy' || (status.isBusy && store.deploymentDirection === 'deploy')) return { kind: 'active' }
        return { kind: previewed ? 'active' : 'todo' }
      case 7:
        if (deployedDone && data?.router_verified) return { kind: 'done' }
        if (deployedDone) return { kind: 'active', note: '待核验' }
        return { kind: 'todo' }
      case 8:
        if (deployedDone && counts.smart_split > 0) return { kind: 'done' }
        if (deployedDone) return { kind: 'active', note: '等待流量' }
        return { kind: 'todo' }
      case 9:
        if (status.code === 'deployed' && data?.router_verified) return { kind: 'done' }
        if (deployedDone) return { kind: 'active', note: !data?.router_verified ? '待核验' : status.label }
        return { kind: 'todo' }
      default: return { kind: 'todo' }
    }
  }

  const deployOps = (store.logs.data?.operations ?? []).filter(op => /deploy|restore|drain|migrate|redeploy|部署|解除|迁移|核验|恢复/i.test(op.kind))
  const stepperList = (
    <ol className="fw-stepper">
      {FIRST_DEPLOY_STEPS.map((label, idx) => {
        const st = stepState(idx)
        return (
          <li key={label} className={st.kind === 'done' ? 'done' : st.kind === 'active' ? 'active' : ''}>
            <b>{st.kind === 'done' ? <Icon name="check" size={12} /> : idx + 1}</b>
            <span className="fw-step-copy">
              <span>{label}</span>
              {st.note && <small>{st.note}</small>}
            </span>
          </li>
        )
      })}
    </ol>
  )

  return (
    <div className="fw-grid-12">
      <div className="col-span-12">
        <ReadBanner
          error={store.deployment.error}
          loading={!data && store.deployment.loading}
          hasData={!!data}
          lastUpdatedAt={store.deployment.updatedAt}
          retry={() => void store.refreshSlice('deployment', { force: true })}
        />
        {error && <div className="fw-banner fw-banner-danger" role="alert"><Icon name="xCircle" size={16} /><span>{redact(error)}</span></div>}
        {feedback && <div className="fw-banner fw-banner-ok" role="status"><Icon name="checkCircle" size={16} /><span>{redact(feedback)}</span></div>}
      </div>

      {/* 顶部主状态卡 + 关键操作 */}
      <div className="col-span-12">
        <Card
          title={<>当前部署状态 <Badge tone={status.tone}>{status.label}</Badge></>}
          subtitle={status.detail}
          action={
            <div className="fw-action-row">
              {canReconcile && (
                <button type="button" className="fw-btn fw-btn-sm" disabled={!!pending || status.isBusy || disabledByReadError} onClick={() => void execute('reconcile')}>
                  <Icon name="refresh" size={14} /> 核验状态
                </button>
              )}
              {status.needsMigration && (
                <button type="button" className="fw-btn fw-btn-primary fw-btn-sm" disabled={!!pending || disabledByReadError || data?.migration_available === false} onClick={() => void execute('migrate')}>
                  迁移历史快照
                </button>
              )}
              {readyToDeploy && (
                <>
                  <button type="button" className="fw-btn fw-btn-sm" disabled={!!pending || disabledByReadError} onClick={() => void execute('preview')}>
                    先查看配置预览
                  </button>
                  <button type="button" className="fw-btn fw-btn-primary fw-btn-sm" disabled={!!pending || disabledByReadError} onClick={() => void execute('deploy')}>
                    自动预览并一键部署
                  </button>
                  <button type="button" className="fw-btn fw-btn-sm" disabled={!!pending || disabledByReadError} onClick={() => setConfirmKind('deploy_all')}>
                    部署并全部开启分流
                  </button>
                </>
              )}
              {isDraining && canCancelDrain && (
                <button type="button" className="fw-btn fw-btn-primary fw-btn-sm" disabled={!!pending || disabledByReadError} onClick={() => void execute('cancel_drain')}>
                  取消解除并恢复部署
                </button>
              )}
              {(isDraining || isError) && canConfirmRestore && (
                <button type="button" className="fw-btn fw-btn-primary fw-btn-sm" disabled={!!pending || disabledByReadError} onClick={() => setConfirmKind('confirm_restored')}>
                  确认并归档恢复
                </button>
              )}
              {(isDeployedFamily || (isError && canRestore)) && (
                <button type="button" className="fw-btn fw-btn-danger-outline fw-btn-sm" disabled={!!pending || disabledByReadError || !canRestore} onClick={() => setConfirmKind('restore')}>
                  一键解除部署
                </button>
              )}
            </div>
          }
        >
          {(pending || status.isBusy) && (
            <div className="fw-banner fw-banner-info" role="status">
              <span>{pending ? `正在执行：${ACTION_LABELS[pending]}` : data?.current_step ? redact(data.current_step) : '正在处理网关变更'}…</span>
              {data?.progress !== undefined && <progress max={100} value={data.progress} />}
            </div>
          )}

          <div className="fw-kpi-row fw-kpi-row-4">
            <div className="fw-kpi">
              <span>主路由地址</span>
              <strong className="fw-mono" style={{ fontSize: 15 }}>{router.router_ip || MISSING}</strong>
              <small>{router.router_model || '待识别型号'}</small>
            </div>
            <div className="fw-kpi">
              <span>FlowWatch 网关</span>
              <strong className="fw-mono" style={{ fontSize: 15 }}>{data?.gateway || ov?.gateway?.lan_ip || MISSING}</strong>
              <small>{ov?.gateway?.interface || 'LAN'}</small>
            </div>
            <div className="fw-kpi">
              <span>当前接入设备</span>
              <strong className="fw-mono">{store.devices.data || ov ? `${counts.enrolled} 台` : MISSING}</strong>
              <small>智能分流 {counts.smart_split} · 待更新 {counts.awaiting_network}</small>
            </div>
            <div className="fw-kpi">
              <span>VPN 服务出口</span>
              <strong style={{ fontSize: 15 }}>{effectiveProvider?.name || MISSING}</strong>
              <small>{effectiveProvider?.available ? '连接可用' : '待核验'}</small>
            </div>
          </div>
        </Card>
      </div>

      {/* 中层等高双栏：网络与协议状态 + 时间与授权记录 */}
      <div className="col-span-6">
        <Card title="网络与协议接管状态" subtitle="与首页、VPN 出口及系统设置共享同一后端核验结论" className="fw-card-fill">
          <FactsList rows={[
            ['DHCP 地址范围', <span className="fw-mono">{data?.dhcp || MISSING}</span>],
            ['DNS 状态', <Badge tone={ov?.dns?.hijack || settings?.dns?.hijack ? 'ok' : 'neutral'}>{chineseState(dnsState)}</Badge>],
            ['IPv4 状态', data?.ipv4_status || MISSING],
            ['IPv6 状态', <Badge tone={store.ipv6Report?.code === 'vpn_verified' ? 'ok' : store.ipv6Report?.bypass_risk ? 'warn' : 'neutral'}>{store.ipv6Report?.label || data?.ipv6_status || MISSING}</Badge>],
            ['旧租约待更新', <span className="fw-mono">{pendingClients.length} 台</span>],
            ['VPN Provider', effectiveProvider ? `${effectiveProvider.name || 'VPN'} · ${effectiveProvider.kind?.toUpperCase() || ''}` : MISSING],
          ]} />
          {store.ipv6Report?.bypass_risk && (
            <div className="fw-notice warn" style={{ marginBottom: 0 }}>
              <strong>IPv6 绕行风险提示：</strong>{store.ipv6Report.summary}
            </div>
          )}
        </Card>
      </div>

      <div className="col-span-6">
        <Card title="部署时间与授权状态" subtitle="路由器密码仅在首次配置或主动变更时按需输入" className="fw-card-fill">
          <FactsList rows={[
            ['首次部署时间', <span className="fw-mono">{formatDateTime(data?.first_deployed_at)}</span>],
            ['最近部署时间', <span className="fw-mono">{formatDateTime(data?.last_deployed_at || data?.deployed_at)}</span>],
            ['最近验证时间', <span className="fw-mono">{formatDateTime(data?.router_verified_at)}</span>],
            ['最近配置更新', <span className="fw-mono">{formatDateTime(data?.updated_at)}</span>],
            ['路由器授权', keychainSaved ? <Badge tone="ok">已保存至钥匙串</Badge> : sessionAuthed ? <Badge tone="info">仅本次会话有效</Badge> : <Badge tone="neutral">未授权（按需弹出）</Badge>],
            ['最近核验结果', data?.router_verified === true ? <Badge tone="ok">已回读核验</Badge> : data?.router_verified === false ? <Badge tone="warn">未通过 / 待核验</Badge> : MISSING],
          ]} />
          {(data?.reconciliation?.diffs?.length || data?.operation_id || isError) && (
            <details className="fw-fold" style={{ marginTop: 10 }} open={isError}>
              <summary>差异诊断与技术详情</summary>
              <FactsList rows={[
                ['内部状态', <span className="fw-mono">{data?.deployment_state || data?.machine_state || MISSING}</span>],
                ['当前操作 ID', <span className="fw-mono">{data?.operation_id || MISSING}</span>],
              ]} />
              {data?.reconciliation?.diffs?.length ? (
                <div className="fw-notice warn">
                  <strong>最近核验差异：</strong>{data.reconciliation.diffs.map(redact).join('；')}
                </div>
              ) : null}
            </details>
          )}
        </Card>
      </div>

      {/* 部署向导（10 步流程） */}
      <div className="col-span-12">
        {isDeployedFamily ? (
          <details className="fw-card fw-fold">
            <summary>部署向导与步骤状态（10 步流程）</summary>
            {stepperList}
          </details>
        ) : (
          <Card title="部署向导（10 步流程）" subtitle="仅在实际完成验证的步骤标记勾选；钥匙串保存为可选步骤">
            {stepperList}
            {previewInfo && store.deploymentPreviewAt && (
              <div className="fw-notice">
                <strong>部署预览：</strong>主路由 <span className="fw-mono">{previewInfo.router || router.router_ip}</span> ·
                目标网关 <span className="fw-mono">{previewInfo.gateway || MISSING}</span> ·
                地址池 <span className="fw-mono">{previewInfo.dhcp || MISSING}</span>
                {previewInfo.details?.length ? ` · ${previewInfo.details.map(redact).join('；')}` : ''}
              </div>
            )}
            {previewInfo && !store.deploymentPreviewAt && (
              <div className="fw-notice warn" role="status">
                预览已过期，请重新读取。
              </div>
            )}
          </Card>
        )}
      </div>

      {/* 最近操作记录 */}
      <div className="col-span-12">
        <Card
          title="最近部署与恢复记录"
          subtitle="基于当前日志集合展示最近操作摘要"
          action={<button type="button" className="fw-btn fw-btn-sm" onClick={() => void store.refreshSlice('logs', { force: true })}>刷新记录</button>}
        >
          {deployOps.length ? (
            <ul className="fw-event-list">
              {deployOps.map(op => (
                <li key={op.id} className="fw-event-item">
                  <Badge tone={op.state === 'failed' ? 'danger' : op.state === 'succeeded' ? 'ok' : 'info'} dot={false}>
                    {op.state === 'succeeded' ? '成功' : op.state === 'failed' ? '失败' : chineseState(op.state)}
                  </Badge>
                  <div>
                    <strong className="fw-mono">{op.kind} · #{op.id.slice(0, 12)}</strong>
                    {op.error && <p>{redact(op.error)}</p>}
                  </div>
                </li>
              ))}
            </ul>
          ) : (
            <FactsList rows={[
              ['历史系统记录时间', <span className="fw-mono">{formatDateTime((data as { system_record_at?: string } | undefined)?.system_record_at)}</span>],
              ['历史说明', (data as { system_record_phase?: string } | undefined)?.system_record_phase || '暂无更多近期记录，点击“刷新记录”从运行中心读取。'],
            ]} />
          )}
        </Card>
      </div>

      {authIntent && (
        <RouterAuthModal
          router={router}
          cancel={() => store.clearDeploymentAuthIntent()}
          resume={() => {
            const saved = authIntent
            store.clearDeploymentAuthIntent()
            void store.refreshSlice('settings', { force: true })
            void execute(saved.action, saved.enableAllAfterDeploy, true, saved.operationId)
          }}
        />
      )}

      {confirmKind === 'restore' && (
        <ConfirmDialog
          title="确认解除网关部署？"
          description="后台将先恢复主路由原始默认网关并保护保留地址，待局域网旧租约安全释放后再完成收尾。切换期间已接入设备可能短暂重连。"
          confirmLabel="确认解除并恢复"
          danger
          busy={!!pending}
          onCancel={() => setConfirmKind(undefined)}
          onConfirm={() => void execute('restore')}
        >
          <div className="fw-notice warn">
            当前待确认租约设备：<strong className="fw-mono">{pendingClients.length}</strong> 台 ·
            目标主路由：<span className="fw-mono">{router.router_ip || MISSING}</span>
          </div>
        </ConfirmDialog>
      )}

      {confirmKind === 'confirm_restored' && (
        <ConfirmDialog
          title="确认归档并完成恢复？"
          description="核验显示现网已恢复原始配置，确认后将归档旧部署快照并将状态标记为“未部署”。"
          confirmLabel="确认归档"
          busy={!!pending}
          onCancel={() => setConfirmKind(undefined)}
          onConfirm={() => void execute('confirm_restored')}
        />
      )}

      {confirmKind === 'deploy_all' && (
        <ConfirmDialog
          title="一键部署并开启全部默认智能分流？"
          description="将执行主路由接管部署，并在部署完成后重置所有普通设备的例外配置，全部设为默认智能分流（基础设施仍保持保护）。"
          confirmLabel="确认部署并全部开启"
          busy={!!pending}
          onCancel={() => setConfirmKind(undefined)}
          onConfirm={() => void execute('deploy', true)}
        />
      )}
    </div>
  )
}
