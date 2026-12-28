import { useEffect, useState, type ReactNode } from 'react'
import { waitForOperation, webApi } from '../../api'
import { RouterAuthModal } from '../../components/RouterAuthModal'
import { chineseState, useAction } from '../../DesktopUI'
import { useFlowWatch } from '../../state/FlowWatchContext'
import { MISSING, type NavPageId, type SettingsSectionId } from '../../state/model'
import type { GatewayAction } from '../../types'
import { Icon, type IconName } from '../icons'
import { Badge, Card, ConfirmDialog, FactsList, ReadBanner } from '../ui'

const NAV_SECTIONS: Array<{ id: SettingsSectionId; label: string; icon: IconName }> = [
  { id: 'basic', label: '基础设置', icon: 'sliders' },
  { id: 'appearance', label: '外观主题', icon: 'sun' },
  { id: 'network', label: '网络与主路由', icon: 'router' },
  { id: 'security', label: '管理员与安全', icon: 'shield' },
  { id: 'maintenance', label: '高级维护', icon: 'cpu' },
  { id: 'about', label: '关于与版本', icon: 'info' },
]

async function exportDiagnostics() {
  const bundle = await webApi.exportDiagnostics()
  const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = 'flowwatch-diagnostics-redacted.json'
  a.click()
  URL.revokeObjectURL(url)
}

const VALID_SECTIONS = new Set<SettingsSectionId>(NAV_SECTIONS.map(i => i.id))

function readSectionFromURL(fallback: SettingsSectionId): SettingsSectionId {
  const raw = new URLSearchParams(window.location.search).get('section') as SettingsSectionId | null
  return raw && VALID_SECTIONS.has(raw) ? raw : fallback
}

export function SettingsPage({
  dark,
  setDark,
  onLogout,
  onNavigate,
  initialSection = 'basic',
}: {
  dark: boolean
  setDark: (dark: boolean) => void
  onLogout: () => void
  onNavigate?: (next: NavPageId) => void
  initialSection?: SettingsSectionId
}) {
  const store = useFlowWatch()
  const [section, setSection] = useState<SettingsSectionId>(() => readSectionFromURL(initialSection))
  const [authorize, setAuthorize] = useState(false)
  const [confirmClearAuth, setConfirmClearAuth] = useState(false)
  const [confirmGateway, setConfirmGateway] = useState<GatewayAction>()
  const [copied, setCopied] = useState(false)
  const [ipv6ModeInfo, setIpv6ModeInfo] = useState<{
    desired_mode: string
    applied_mode?: string
    verified_mode?: string
    effective_mode?: string
    effective_label: string
    dns_ipv6_enabled?: boolean
    expected_dns_ipv6?: boolean
    runtime_verified?: boolean
    last_applied_at?: string
    last_verified_at?: string
    failure_reason?: string
    limitations?: string[]
    impact: string
    affects_normal_access: string
    user_action_required: string
  } | null>(null)
  const action = useAction(() => { void store.refreshSlice('settings', { force: true }); void store.refreshSlice('deployment', { force: true }); void store.refreshSlice('overview', { force: true }) })

  useEffect(() => {
    let active = true
    void fetch('/api/v1/v2/ipv6/mode', { credentials: 'same-origin' })
      .then(res => (res.ok ? res.json() : null))
      .then(data => { if (active && data) setIpv6ModeInfo(data) })
      .catch(() => {})
    return () => { active = false }
  }, [])

  useEffect(() => {
    const sync = () => setSection(readSectionFromURL(initialSection))
    window.addEventListener('popstate', sync)
    return () => window.removeEventListener('popstate', sync)
  }, [initialSection])

  function selectSection(next: SettingsSectionId) {
    setSection(next)
    const params = new URLSearchParams(window.location.search)
    params.set('section', next)
    history.replaceState(null, '', `${window.location.pathname}?${params.toString()}`)
  }

  const settings = store.settings.data
  const ov = store.overview.data
  const router = store.routerInfo
  const allowed = settings?.allowed_actions ?? {}
  const reasons = settings?.disabled_reasons ?? {}
  const canControl = (cmd: GatewayAction) => !!settings && !store.settings.error && allowed[cmd] === true
  const uiVersion = typeof __FLOWWATCH_VERSION__ === 'string' && __FLOWWATCH_VERSION__ !== 'dev' ? __FLOWWATCH_VERSION__ : ''
  const backendVersion = settings?.version || ov?.version || ''
  const versionDiffers = !!uiVersion && !!backendVersion && uiVersion !== backendVersion

  const gatewayActions: Array<[GatewayAction, string]> = [
    ['start', '启动网关'],
    ['stop', '停止网关'],
    ['reload', '重载网关'],
  ]

  function executeGatewayControl(cmd: GatewayAction) {
    setConfirmGateway(undefined)
    if (!canControl(cmd)) return
    const label = gatewayActions.find(([k]) => k === cmd)?.[1] || cmd
    void action.run(async () => {
      const op = await webApi.gateway(cmd)
      if (op?.state === 'failed') throw new Error('Gateway operation failed')
      if (op?.id && op.state !== 'succeeded') await waitForOperation(op.id)
    }, `${label}操作已完成。`)
  }

  async function copyCommit() {
    const commit = settings?.commit || ov?.commit
    if (!commit) return
    try {
      await navigator.clipboard.writeText(commit)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 2000)
    } catch { /* ignore clipboard denial */ }
  }

  const commit = settings?.commit || ov?.commit

  return (
    <div className="fw-settings-layout">
      <nav className="fw-settings-nav" aria-label="设置分类">
        {NAV_SECTIONS.map(item => (
          <button
            key={item.id}
            type="button"
            aria-current={section === item.id ? 'true' : undefined}
            onClick={() => selectSection(item.id)}
          >
            <Icon name={item.icon} size={16} />
            <span>{item.label}</span>
          </button>
        ))}
      </nav>

      <div className="fw-settings-body">
        <ReadBanner
          error={store.settings.error}
          loading={!settings && store.settings.loading}
          hasData={!!settings}
          lastUpdatedAt={store.settings.updatedAt}
          retry={() => void store.refreshSlice('settings', { force: true })}
        />
        {action.feedback}

        {section === 'basic' && (
          <div className="fw-grid-12 fw-grid-equal">
            <div className="col-span-6">
              <Card title="默认接入与分流策略" subtitle="新终端零配置自动接入" className="fw-card-fill">
                <FactsList rows={[
                  ['默认策略', <Badge tone="ok">{router.default_policy === 'DEFAULT_SMART_SPLIT' ? '默认智能分流' : router.default_policy || MISSING}</Badge>],
                  ['新设备行为', '自动接入智能分流（国内直连 · 国外 VPN）'],
                  ['老设备重连', '自动恢复既有策略与手动直连例外'],
                  ['基础设施保护', '主路由、Mesh 与 FlowWatch 本机始终受保护'],
                  ['VPN 故障保护', '禁止将 VPN 流量静默回退至 DIRECT'],
                ]} />
              </Card>
            </div>
            <div className="col-span-6">
              <Card title="网关与数据保留" subtitle="部署与解除操作已独立至“部署管理”页面" className="fw-card-fill" action={onNavigate && (
                <button type="button" className="fw-btn fw-btn-sm" onClick={() => onNavigate('deployment')}>
                  部署管理 <Icon name="chevronRight" size={14} />
                </button>
              )}>
                <FactsList rows={[
                  ['当前部署状态', <Badge tone={store.deploymentStatus.tone}>{store.deploymentStatus.label}</Badge>],
                  ['设备别名与身份库', '保留于本机 store，升级不清空'],
                  ['历史流量账本', '保留于本机 SQLite 账本'],
                  ['部署恢复快照', '独立保管，恢复前不覆盖'],
                ]} />
              </Card>
            </div>
          </div>
        )}

        {section === 'appearance' && (
          <div className="fw-grid-12 fw-grid-equal">
            <div className="col-span-6">
              <Card title="外观主题" subtitle="浅色与深色主题即时生效并自动记忆" className="fw-card-fill">
                <div className="fw-seg" role="group" aria-label="外观主题" style={{ marginBottom: 12 }}>
                  <button type="button" aria-pressed={!dark} onClick={() => setDark(false)}>
                    <Icon name="sun" size={14} /> 浅色
                  </button>
                  <button type="button" aria-pressed={dark} onClick={() => setDark(true)}>
                    <Icon name="moon" size={14} /> 深色
                  </button>
                </div>
                <p className="fw-sub" style={{ margin: 0 }}>采用深海军蓝导航与青绿色主操作色，全站 7 个页面与抽屉/弹窗保持统一语义配色。</p>
              </Card>
            </div>
            <div className="col-span-6">
              <Card title="显示偏好说明" subtitle="等宽数字与统一排版" className="fw-card-fill">
                <FactsList rows={[
                  ['数字字体', '等宽表格数字（tabular-nums）'],
                  ['当前主题', dark ? '深色模式（舒适深蓝灰）' : '浅色模式（柔和灰白）'],
                  ['导航布局', '7 个独立一级入口 · 支持窄屏折叠'],
                ]} />
              </Card>
            </div>
          </div>
        )}

        {section === 'network' && (
          <div className="fw-grid-12 fw-grid-equal">
            <div className="col-span-6">
              <Card title="主路由连接与授权" subtitle="授权默认仅本次会话有效，可选保存至钥匙串" className="fw-card-fill">
                <FactsList rows={[
                  ['主路由型号', router.router_model || MISSING],
                  ['管理地址', <span className="fw-mono">{router.router_ip || MISSING}</span>],
                  ['授权状态', router.keychain_saved || router.router_auth_mode === 'keychain'
                    ? <Badge tone="ok">已保存钥匙串</Badge>
                    : router.router_auth_mode === 'session'
                      ? <Badge tone="info">仅本次会话有效</Badge>
                      : <Badge tone="neutral">未授权</Badge>],
                ]} />
                <div className="fw-action-row" style={{ marginTop: 14 }}>
                  <button type="button" className="fw-btn fw-btn-primary fw-btn-sm" disabled={action.pending} onClick={() => setAuthorize(true)}>
                    输入 / 更新路由器密码
                  </button>
                  <button type="button" className="fw-btn fw-btn-sm" disabled={action.pending} onClick={() => setConfirmClearAuth(true)}>
                    清除已保存授权
                  </button>
                </div>
              </Card>
            </div>
            <div className="col-span-6">
              <Card title="DNS 与网络接口" subtitle="只读展示运行中拓扑，避免误改家庭网络" className="fw-card-fill">
                <FactsList rows={[
                  ['LAN 接口 / 地址', <span className="fw-mono">{settings?.gateway?.interface || ov?.gateway?.interface || MISSING} · {settings?.gateway?.lan_ip || ov?.gateway?.lan_ip || MISSING}</span>],
                  ['DNS 服务状态', chineseState(settings?.dns?.state || ov?.dns?.state)],
                  ['上游 DNS', settings?.dns?.upstream || ov?.dns?.upstream || MISSING],
                  ['TUN 接口', <span className="fw-mono">{settings?.tun?.interface || ov?.tun?.interface || '未确认'}</span>],
                  ['IPv6 实际状态', <Badge tone={store.ipv6Report?.code === 'vpn_verified' ? 'ok' : store.ipv6Report?.bypass_risk ? 'warn' : 'neutral'}>{store.ipv6Report?.label || '待检测'}</Badge>],
                ]} />
              </Card>
            </div>
            <div className="col-span-12">
              <Card title="IPv6 访问模式" subtitle="默认根据当前 VPN 能力自动选择，无需理解底层网络细节">
                <div className="fw-seg" role="group" aria-label="IPv6 模式" style={{ marginBottom: 10 }}>
                  {([
                    ['auto', '自动选择（推荐）'],
                    ['ipv4_compat', 'IPv4 兼容模式'],
                    ['dual_stack', '原生双栈模式'],
                  ] as const).map(([id, label]) => (
                    <button
                      key={id}
                      type="button"
                      disabled={action.pending}
                      aria-pressed={(ipv6ModeInfo?.desired_mode || 'auto') === id}
                      onClick={() => void action.run(async () => {
                        const res = await fetch('/api/v1/v2/ipv6/mode', {
                          method: 'POST',
                          headers: { 'Content-Type': 'application/json' },
                          credentials: 'same-origin',
                          body: JSON.stringify({ mode: id }),
                        })
                        const next = await res.json().catch(() => null)
                        if (next && next.desired_mode) setIpv6ModeInfo(next)
                        if (!res.ok) throw new Error(next?.error?.message || next?.failure_reason || `HTTP ${res.status}`)
                        return next
                      }, next => `已切换 IPv6 偏好为“${label}”（实际生效：${next?.effective_label || '待核验'}${next?.runtime_verified ? ' · 运行态已核验' : ' · 待运行态核验'}）。`)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                {ipv6ModeInfo && (
                  <>
                    <p className="fw-sub" style={{ margin: 0 }}>
                      <strong>当前生效：{ipv6ModeInfo.effective_label}</strong>
                      {' · '}
                      <Badge tone={ipv6ModeInfo.runtime_verified ? 'ok' : ipv6ModeInfo.failure_reason ? 'danger' : 'warn'}>
                        {ipv6ModeInfo.runtime_verified ? '运行态已核验' : ipv6ModeInfo.failure_reason ? '应用异常' : '待运行态核验'}
                      </Badge>
                      {' · '}
                      {ipv6ModeInfo.impact} {ipv6ModeInfo.affects_normal_access} {ipv6ModeInfo.user_action_required}
                    </p>
                    {ipv6ModeInfo.failure_reason && (
                      <div className="fw-notice warn" style={{ marginTop: 8, marginBottom: 0 }}>
                        {ipv6ModeInfo.failure_reason}
                      </div>
                    )}
                    <details className="fw-fold" style={{ marginTop: 8 }}>
                      <summary>展开 IPv6 运行态技术详情</summary>
                      <FactsList rows={[
                        ['期望模式', <span className="fw-mono">{ipv6ModeInfo.desired_mode}</span>],
                        ['已应用模式', <span className="fw-mono">{ipv6ModeInfo.applied_mode || MISSING}</span>],
                        ['已核验模式', <span className="fw-mono">{ipv6ModeInfo.verified_mode || MISSING}</span>],
                        ['Mihomo dns.ipv6', <span className="fw-mono">{ipv6ModeInfo.dns_ipv6_enabled === undefined ? MISSING : String(ipv6ModeInfo.dns_ipv6_enabled)}</span>],
                        ['最近核验时间', <span className="fw-mono">{ipv6ModeInfo.last_verified_at || MISSING}</span>],
                      ]} />
                      {ipv6ModeInfo.limitations?.length ? (
                        <ul style={{ margin: '6px 0 0', paddingLeft: 18, fontSize: 12 }}>
                          {ipv6ModeInfo.limitations.map((item, idx) => <li key={idx}>{item}</li>)}
                        </ul>
                      ) : null}
                    </details>
                  </>
                )}
              </Card>
            </div>
          </div>
        )}

        {section === 'security' && (
          <div className="fw-grid-12 fw-grid-equal">
            <div className="col-span-6">
              <Card title="管理员会话" subtitle="Cookie 与 CSRF 双重会话保护" className="fw-card-fill" action={
                <button type="button" className="fw-btn fw-btn-sm" disabled={action.pending} onClick={() => void action.run(async () => { await webApi.logout(); onLogout() })}>
                  <Icon name="logOut" size={14} /> 退出登录
                </button>
              }>
                <FactsList rows={[
                  ['会话状态', <Badge tone="ok">已验证</Badge>],
                  ['凭据脱敏', '日志与诊断包自动脱敏口令与 Token'],
                  ['访问保护', '管理接口强制 CSRF 校验'],
                ]} />
              </Card>
            </div>
            <div className="col-span-6">
              <Card title="数据备份与诊断导出" subtitle="导出内容已自动脱敏敏感字段" className="fw-card-fill">
                <p className="fw-sub" style={{ marginTop: 0 }}>包含运行态摘要、服务健康、网络配置与近期异常日志（不含路由器密码与管理员口令）。</p>
                <div className="fw-action-row" style={{ marginTop: 12 }}>
                  <button type="button" className="fw-btn fw-btn-primary fw-btn-sm" disabled={action.pending} onClick={() => void action.run(exportDiagnostics, '已导出脱敏诊断包。')}>
                    <Icon name="export" size={14} /> 导出脱敏诊断包
                  </button>
                </div>
              </Card>
            </div>
          </div>
        )}

        {section === 'maintenance' && (
          <Card title="高级维护" subtitle="正常运行期间无需操作，已默认折叠以防误触">
            <details className="fw-fold">
              <summary>展开网关进程控制与授权清理（高危运维操作）</summary>
              <div className="fw-notice warn" style={{ marginTop: 10 }}>
                停止或重载网关可能导致局域网已接入客户端短暂断网；如需彻底撤回接管，请前往“部署管理 → 一键解除部署”。
              </div>
              <div className="fw-action-row" style={{ marginTop: 12 }}>
                {gatewayActions.map(([cmd, label]) => (
                  <button
                    key={cmd}
                    type="button"
                    className={`fw-btn fw-btn-sm ${cmd === 'stop' ? 'fw-btn-danger' : ''}`}
                    disabled={action.pending || !canControl(cmd)}
                    title={reasons[cmd] || (!canControl(cmd) ? '当前状态未授权执行该操作' : undefined)}
                    onClick={() => cmd === 'start' ? executeGatewayControl(cmd) : setConfirmGateway(cmd)}
                  >
                    {label}
                  </button>
                ))}
                <button type="button" className="fw-btn fw-btn-sm" disabled={action.pending} onClick={() => setConfirmClearAuth(true)}>
                  清除主路由授权
                </button>
              </div>
              {Object.entries(reasons).map(([k, r]) => (
                <p key={k} className="fw-sub" style={{ margin: '8px 0 0' }}>{gatewayActions.find(([c]) => c === k)?.[1] || k}不可用：{r}</p>
              ))}
            </details>
          </Card>
        )}

        {section === 'about' && (
          <div className="fw-grid-12 fw-grid-equal">
            <div className="col-span-6">
              <Card title="关于 FlowWatch" className="fw-card-fill">
                <FactsList rows={[
                  versionDiffers
                    ? ['前端界面版本', <span className="fw-mono">V{uiVersion}</span>]
                    : ['产品版本', <span className="fw-mono">{(uiVersion || backendVersion) ? `V${(uiVersion || backendVersion).replace(/^v/i, '')}` : MISSING}</span>],
                  ...(versionDiffers ? [['后端运行版本', <span className="fw-mono">V{backendVersion.replace(/^v/i, '')}</span>] as [string, ReactNode]] : []),
                  ['构建 Commit', commit ? (
                    <span className="fw-action-row">
                      <span className="fw-mono">{settings?.short_commit || commit.slice(0, 7)}</span>
                      <button type="button" className="fw-btn fw-btn-sm" onClick={() => void copyCommit()}>
                        <Icon name="copy" size={13} /> {copied ? '已复制' : '复制'}
                      </button>
                    </span>
                  ) : MISSING],
                  ['IPv6 能力边界', store.ipv6Report?.label || '地址通告由主路由管理，出口能力以实测为准'],
                ]} />
              </Card>
            </div>
            <div className="col-span-6">
              <Card title="后台核心服务" className="fw-card-fill">
                <FactsList rows={[
                  ['Helper 服务', <Badge tone={settings?.background_services?.helper?.includes('run') ? 'ok' : 'neutral'}>{chineseState(settings?.background_services?.helper || ov?.background_services?.helper)}</Badge>],
                  ['Control 服务', <Badge tone={settings?.background_services?.control?.includes('run') ? 'ok' : 'neutral'}>{chineseState(settings?.background_services?.control || ov?.background_services?.control)}</Badge>],
                  ['数据面状态', chineseState(settings?.gateway?.state || ov?.gateway?.state)],
                ]} />
              </Card>
            </div>
          </div>
        )}
      </div>

      {authorize && (
        <RouterAuthModal
          router={router}
          cancel={() => setAuthorize(false)}
          resume={() => { setAuthorize(false); void store.refreshSlice('settings'); void store.refreshSlice('deployment') }}
        />
      )}

      {confirmClearAuth && (
        <ConfirmDialog
          title="清除主路由授权？"
          description="将清除当前会话授权及 macOS 钥匙串中保存的路由器密码，下次执行部署或解除操作时需重新输入。"
          confirmLabel="确认清除"
          danger
          busy={action.pending}
          onCancel={() => setConfirmClearAuth(false)}
          onConfirm={() => { setConfirmClearAuth(false); void action.run(webApi.clearRouterAuth, '已清除主路由授权。') }}
        />
      )}

      {confirmGateway && (
        <ConfirmDialog
          title={confirmGateway === 'stop' ? '确认停止网关？' : '确认重载网关？'}
          description={confirmGateway === 'stop'
            ? '停止期间已续租至网关的客户端可能短暂断网，请谨慎操作。'
            : '重载期间活跃连接可能短暂中断。'}
          confirmLabel={confirmGateway === 'stop' ? '确认停止' : '确认重载'}
          danger={confirmGateway === 'stop'}
          busy={action.pending}
          onCancel={() => setConfirmGateway(undefined)}
          onConfirm={() => executeGatewayControl(confirmGateway)}
        />
      )}
    </div>
  )
}
