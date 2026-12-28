import type { Deployment } from '../api'
import type {
  DeviceCounts,
  IPv6StatusReport,
  LogEntry,
  ProvidersResponse,
  Quality,
  RouterSettings,
  TrafficAmounts,
  VPNProvider,
  WebDevice,
  WebLogs,
  WebOverview,
  WebSettings,
} from '../types'
import { chineseState } from '../DesktopUI'

export type NavPageId = 'overview' | 'deployment' | 'devices' | 'traffic' | 'providers' | 'logs' | 'settings'
export type SettingsSectionId = 'basic' | 'appearance' | 'network' | 'security' | 'maintenance' | 'about'
export type Tone = 'ok' | 'warn' | 'danger' | 'info' | 'neutral'

export interface ThroughputSample {
  ts: number
  download?: number
  upload?: number
  directRate?: number
  vpnRate?: number
}

export type DeploymentPhase8 =
  | 'unknown'
  | 'undeployed'
  | 'deploying'
  | 'deployed'
  | 'draining'
  | 'awaiting_clients'
  | 'partial_effective'
  | 'deploy_error'
  | 'restore_error'

export interface UnifiedDeploymentStatus {
  code: DeploymentPhase8
  label: string
  tone: Tone
  detail: string
  pendingClients: string[]
  needsMigration: boolean
  isBusy: boolean
}

export interface DeviceStatusDimensions {
  presence: { code: 'online' | 'offline' | 'unknown'; label: string; tone: Tone }
  policy: {
    code: 'smart_split' | 'manual_direct' | 'paused' | 'protected' | 'unmanaged'
    label: string
    tone: Tone
    sourceLabel: string
  }
  effective: {
    code: 'effective' | 'pending_dhcp' | 'pending_traffic' | 'offline' | 'identity_pending' | 'failed' | 'unmanaged'
    label: string
    tone: Tone
    reason?: string
  }
}

export interface NetworkEventItem {
  id: string
  timestamp?: string
  category: 'device' | 'vpn' | 'identity' | 'ipv6' | 'deployment'
  level: 'info' | 'warn' | 'error'
  title: string
  message: string
  deviceId?: string
}

export type LogCategory = 'all' | 'anomaly' | 'gateway' | 'vpn' | 'device' | 'diagnostic'

export interface CapabilityCheckItem {
  key: 'tcp_v4' | 'udp_v4' | 'tcp_v6' | 'udp_v6' | 'dns'
  label: string
  status: 'verified' | 'unsupported' | 'failed' | 'unverified'
  statusLabel: string
  tone: Tone
  detail: string
}

export const MISSING = '—'

export const roleLabels: Partial<Record<NonNullable<WebDevice['role']>, string>> = {
  gateway_host: '本机 · 网关主机',
  main_router: '主路由',
  mesh_node: 'Mesh 节点',
  infrastructure: '网络基础设施',
}

export const deviceTypeLabels: Record<string, string> = {
  phone: '手机',
  tablet: '平板电脑',
  computer: '电脑',
  laptop: '笔记本电脑',
  tv: '电视',
  speaker: '音箱',
  appliance: '家电',
  console: '游戏机',
  router: '路由器',
}

export function redact(value: string): string {
  return value
    .replace(/\b[a-z][a-z\d+.-]*:\/\/[^\s/@]+@/gi, match => match.split('://')[0] + '://[已隐藏]@')
    .replace(/stok=[^/\s"&']+/gi, 'stok=[已隐藏]')
    .replace(/(["']?(?:authorization|cookie|set-cookie|x-csrf-token|csrf_token|access_token|api[_-]?key|token|passcode|password|secret|opensurge_session|code)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|(?:bearer|basic)\s+[^\s,;]+|[^\s&,;}]+)/gi, '$1[已隐藏]')
    .replace(/\b(?:bearer|basic)\s+[a-z\d+/_.=-]+/gi, '[已隐藏]')
    .replace(/((?:authorization|(?:set-)?cookie)\s*:\s*)\[已隐藏\][^\r\n]*/gi, '$1[已隐藏]')
}

export function sumAmounts(amounts?: TrafficAmounts): number | undefined {
  if (!amounts) return undefined
  if (amounts.total !== undefined) return amounts.total
  if (amounts.download !== undefined && amounts.upload !== undefined) return amounts.download + amounts.upload
  return undefined
}

export function isOrdinaryDevice(d: WebDevice): boolean {
  return d.policy_source !== 'PROTECTED' && !d.protected && (!d.role || d.role === 'client')
}

export function isProtectedOrPendingIdentity(d: WebDevice): boolean {
  return !isOrdinaryDevice(d) || d.identity_group === 'identity_pending' || d.identity_group === 'protected' || d.enrollment_state === 'unknown'
}

export function deviceGroupOf(d: WebDevice): 'current' | 'history' | 'identity_pending' | 'protected' {
  if (d.identity_group) return d.identity_group
  if (d.role === 'identity_conflict') return 'identity_pending'
  if (isProtectedOrPendingIdentity(d)) return 'protected'
  if (d.presence === 'offline') return 'history'
  return 'current'
}

export function isDeviceMutable(d: WebDevice, mutable = true): boolean {
  return !!(mutable && !isProtectedOrPendingIdentity(d) && d.id && d.ip && d.mac && d.presence !== 'offline' && d.identity_group !== 'history')
}

export function deviceLabel(d: WebDevice): string {
  return d.alias || d.name || d.ip || d.mac || '未知设备'
}

export function deviceConfirmed(d: WebDevice): boolean {
  return !!d.id && !d.protected && ['enrolled', 'enrolled_smart_split', 'enrolled_direct_only'].includes(d.enrollment_state || '')
}

export function ipv6AddressType(ip: string): string {
  if (/^f[cd]/i.test(ip)) return 'ULA'
  if (/^fe[89ab]/i.test(ip)) return 'Link-Local'
  return /^[23][a-f0-9]{3}:/i.test(ip) ? 'Global' : '其他'
}

export function policySourceLabel(source?: string): string {
  switch (source) {
    case 'MANUAL_DIRECT': return '手动直连例外'
    case 'MANUAL_SMART_SPLIT': return '手动智能分流'
    case 'DEFAULT_SMART_SPLIT': return '默认智能分流'
    case 'PROTECTED': return '基础设施保护'
    default: return ''
  }
}

export function deviceToggleChecked(d: WebDevice, defaultPolicy?: string): boolean {
  if (d.policy_source) return d.policy_source !== 'MANUAL_DIRECT'
  if (d.policy_preference === 'direct') return false
  if (d.policy_preference === 'smart_split') return true
  if (defaultPolicy === 'DEFAULT_SMART_SPLIT') return d.proxy_enabled !== false
  return d.proxy_enabled ?? true
}

export function getDeviceDimensions(
  d: WebDevice,
  opts?: { policyMutable?: boolean; defaultPolicy?: string },
): DeviceStatusDimensions {
  const presenceCode = d.presence === 'online' ? 'online' : d.presence === 'offline' ? 'offline' : 'unknown'
  const presence: DeviceStatusDimensions['presence'] = {
    code: presenceCode,
    label: presenceCode === 'online' ? '在线' : presenceCode === 'offline' ? '离线' : '未知',
    tone: presenceCode === 'online' ? 'ok' : presenceCode === 'offline' ? 'neutral' : 'warn',
  }

  const protectedRole = isProtectedOrPendingIdentity(d) && d.role !== 'identity_conflict'
  const sourceLabel = policySourceLabel(d.policy_source)
  let policy: DeviceStatusDimensions['policy']
  if (protectedRole) {
    policy = { code: 'protected', label: '受保护设备', tone: 'info', sourceLabel: sourceLabel || roleLabels[d.role!] || '自动保护' }
  } else if (d.role === 'identity_conflict') {
    policy = { code: 'paused', label: '暂停管理', tone: 'warn', sourceLabel: '身份待确认' }
  } else if (opts?.policyMutable === false) {
    policy = {
      code: 'paused',
      label: '暂停管理',
      tone: 'warn',
      sourceLabel: sourceLabel || '当前状态暂不可变更',
    }
  } else if (d.policy_source === 'MANUAL_DIRECT' || d.policy_preference === 'direct' || (!d.policy_source && d.proxy_enabled === false && d.enrollment_state !== 'not_enrolled')) {
    policy = { code: 'manual_direct', label: '手动直连', tone: 'neutral', sourceLabel: sourceLabel || '用户例外' }
  } else if (d.enrollment_state === 'not_enrolled' || d.effective_state === 'unmanaged') {
    policy = { code: 'unmanaged', label: '暂停管理', tone: 'neutral', sourceLabel: '未接管' }
  } else {
    policy = { code: 'smart_split', label: 'VPN 智能分流', tone: 'ok', sourceLabel: sourceLabel || '默认策略' }
  }

  const effRaw = d.effective_state || d.enrollment_state
  const pendingReasonMap: Record<NonNullable<WebDevice['pending_reason']>, string> = {
    offline: '设备当前离线',
    identity_conflict: '历史 MAC 记录，请先核验身份',
    awaiting_dhcp_lease: '等待 DHCP 续租',
    awaiting_first_gateway_traffic: '等待首次网关流量',
  }
  const reason = d.pending_reason ? pendingReasonMap[d.pending_reason] : undefined

  let effective: DeviceStatusDimensions['effective']
  if (d.role === 'identity_conflict' || d.pending_reason === 'identity_conflict') {
    effective = { code: 'identity_pending', label: '身份待确认', tone: 'warn', reason: reason || '发现冲突或历史 MAC 记录' }
  } else if (protectedRole) {
    effective = { code: 'effective', label: '已保护', tone: 'info', reason: roleLabels[d.role!] || '不纳入代理接管' }
  } else if (effRaw === 'failed') {
    effective = { code: 'failed', label: '执行失败', tone: 'danger', reason }
  } else if (effRaw === 'offline' || d.pending_reason === 'offline') {
    effective = { code: 'offline', label: '设备离线', tone: 'neutral', reason: reason || '设备当前离线' }
  } else if (effRaw === 'pending_dhcp' || d.pending_reason === 'awaiting_dhcp_lease') {
    effective = { code: 'pending_dhcp', label: '等待地址续租', tone: 'warn', reason }
  } else if (effRaw === 'pending_traffic' || d.pending_reason === 'awaiting_first_gateway_traffic') {
    effective = { code: 'pending_traffic', label: '未经过本机网关', tone: 'warn', reason }
  } else if (effRaw === 'pending_apply' || effRaw === 'pending') {
    effective = d.presence === 'offline'
      ? { code: 'offline', label: '设备离线', tone: 'neutral', reason: reason || '设备当前离线' }
      : { code: 'pending_traffic', label: '等待联网', tone: 'warn', reason: reason || '策略已下发，等待客户端生效' }
  } else if (effRaw === 'smart_split' || effRaw === 'enrolled_smart_split' || effRaw === 'direct' || effRaw === 'enrolled_direct_only' || effRaw === 'enrolled') {
    effective = { code: 'effective', label: '已生效', tone: 'ok' }
  } else if (effRaw === 'unmanaged' || effRaw === 'not_enrolled') {
    effective = { code: 'unmanaged', label: '未接管', tone: 'neutral', reason }
  } else {
    effective = { code: 'identity_pending', label: '身份待确认', tone: 'warn', reason }
  }

  return { presence, policy, effective }
}

export function deriveDeviceCounts(rows: WebDevice[] | undefined, authoritative?: DeviceCounts): Required<DeviceCounts> {
  const list = rows ?? []
  const byGroup = { current: 0, history: 0, identity_pending: 0, protected: 0 }
  let onlineConfirmed = 0
  let smartSplit = 0
  let manualDirect = 0
  let awaitingNetwork = 0
  let failed = 0
  let enrolled = 0
  let manageable = 0
  let discovered = 0

  for (const d of list) {
    byGroup[deviceGroupOf(d)]++
    if (isOrdinaryDevice(d)) {
      discovered++
      if (d.presence === 'online') onlineConfirmed++
      if (d.policy_source === 'MANUAL_DIRECT') manualDirect++
      const dims = getDeviceDimensions(d)
      if (dims.effective.code === 'effective' && dims.policy.code === 'smart_split') smartSplit++
      if (dims.effective.code === 'failed') failed++
      if (dims.effective.code === 'pending_dhcp' || dims.effective.code === 'pending_traffic') awaitingNetwork++
    }
    if (deviceConfirmed(d)) enrolled++
    if (isDeviceMutable(d, true)) manageable++
  }

  const total = authoritative?.total_records ?? list.length
  return {
    total_records: total,
    current_clients: authoritative?.current_clients ?? byGroup.current,
    history_offline: authoritative?.history_offline ?? byGroup.history,
    identity_pending: authoritative?.identity_pending ?? byGroup.identity_pending,
    protected_count: authoritative?.protected_count ?? byGroup.protected,
    online_confirmed: authoritative?.online_confirmed ?? onlineConfirmed,
    enrolled: authoritative?.enrolled ?? enrolled,
    smart_split: authoritative?.smart_split ?? smartSplit,
    manual_direct: authoritative?.manual_direct ?? manualDirect,
    awaiting_network: authoritative?.awaiting_network ?? awaitingNetwork,
    pending: authoritative?.pending ?? awaitingNetwork,
    failed: authoritative?.failed ?? failed,
    discovered: authoritative?.discovered ?? discovered,
    manageable: authoritative?.manageable ?? manageable,
  }
}

export function deriveDeploymentStatus(
  deployment?: Deployment,
  overview?: WebOverview,
  counts?: DeviceCounts,
  devices?: WebDevice[],
  opts?: { pendingDirection?: 'deploy' | 'restore' | 'other'; error?: boolean },
): UnifiedDeploymentStatus {
  const needsMigration = !!(deployment?.needs_migration || deployment?.phase === 'legacy' || deployment?.phase === 'migration_required')
  const pendingClients = deployment?.pending_lease_clients ?? deployment?.legacy_clients ?? []
  // Authoritative machine state ALWAYS beats legacy Chinese `state` strings.
  const machineState = (deployment?.deployment_state || deployment?.machine_state || overview?.deployment_state || '').trim().toLowerCase()
  const phaseState = (deployment?.phase || '').trim().toLowerCase()
  const hasEvidence = !!(machineState || phaseState || deployment?.can_restore !== undefined || deployment?.canRestore !== undefined || deployment?.can_deploy !== undefined || deployment?.canDeploy !== undefined)

  if (!hasEvidence) {
    return {
      code: 'unknown',
      label: '状态未知',
      tone: 'neutral',
      detail: opts?.error ? '暂时无法获取网关部署状态，请重试' : '正在等待部署状态核验结果',
      pendingClients: [],
      needsMigration: false,
      isBusy: false,
    }
  }

  const stepText = deployment?.current_step ? redact(deployment.current_step) : ''
  const isRestoringPhase = phaseState === 'restoring' || phaseState === 'undeploying' || opts?.pendingDirection === 'restore' || /解除|恢复原始/.test(stepText)
  const isBusy = machineState === 'deploying' || phaseState === 'busy' || phaseState === 'deploying' || phaseState === 'restoring' || phaseState === 'undeploying' || !!opts?.pendingDirection

  if (machineState === 'draining' || phaseState === 'draining' || (isBusy && isRestoringPhase)) {
    return {
      code: 'draining',
      label: '正在解除',
      tone: 'warn',
      detail: pendingClients.length > 0
        ? `已恢复主路由网关，尚有 ${pendingClients.length} 台设备等待租约更新`
        : (stepText ? `当前步骤：${stepText}` : '后台正在核验并收尾恢复流程'),
      pendingClients,
      needsMigration,
      isBusy: phaseState === 'restoring' || phaseState === 'undeploying' || opts?.pendingDirection === 'restore' || (phaseState === 'busy' && isRestoringPhase),
    }
  }
  if (isBusy) {
    // Backend returns deployment_state='deploying' + phase='busy' for restore as well.
    const isDeployDir = opts?.pendingDirection === 'deploy' || phaseState === 'deploying' || (machineState === 'deploying' && phaseState !== 'busy')
    return {
      code: 'deploying',
      label: isDeployDir ? '正在部署' : '正在处理网关变更',
      tone: 'info',
      detail: stepText ? `当前步骤：${stepText}` : (isDeployDir ? '正在配置主路由与网关服务' : '正在等待网关操作完成'),
      pendingClients,
      needsMigration,
      isBusy: true,
    }
  }
  if (machineState === 'recovery_required') {
    const diffText = deployment?.reconciliation?.diffs?.map(redact).join('；')
    return {
      code: 'restore_error',
      label: '恢复异常',
      tone: 'danger',
      detail: (deployment?.blocker_reason ? redact(deployment.blocker_reason) : '') || diffText || '恢复核验存在差异，请前往设置核验处理',
      pendingClients,
      needsMigration,
      isBusy: false,
    }
  }
  if (needsMigration || machineState === 'pending_verification' || machineState === 'deploy_failed' || machineState === 'failed' || phaseState === 'failed') {
    return {
      code: 'deploy_error',
      label: '部署异常',
      tone: 'danger',
      detail: needsMigration ? '历史配置快照待迁移核验' : (redact(deployment?.blocker_reason || deployment?.message || '部署状态异常，请核验后重试')),
      pendingClients,
      needsMigration,
      isBusy: false,
    }
  }
  if (machineState === 'undeployed' || machineState === 'restored' || machineState === 'idle') {
    if (deployment?.reconciliation?.diffs?.length) {
      return {
        code: 'restore_error',
        label: '恢复异常',
        tone: 'warn',
        detail: deployment.reconciliation.diffs.map(redact).join('；'),
        pendingClients,
        needsMigration,
        isBusy: false,
      }
    }
    return {
      code: 'undeployed',
      label: '未部署',
      tone: 'neutral',
      detail: '尚未接管家庭默认网关，可前往“部署管理”启动部署引导',
      pendingClients,
      needsMigration,
      isBusy: false,
    }
  }
  if (machineState === 'deployed' || (!machineState && (phaseState === 'deployed' || deployment?.state === '已部署' || deployment?.state === '统一 DHCP'))) {
    const smart = counts?.smart_split ?? 0
    const awaiting = counts?.awaiting_network ?? 0
    const failed = counts?.failed ?? 0
    const hasPendingDhcpDevice = (devices ?? []).some(d => isOrdinaryDevice(d) && (d.effective_state === 'pending_dhcp' || d.pending_reason === 'awaiting_dhcp_lease'))
    if (failed > 0 || (smart > 0 && awaiting > 0)) {
      return {
        code: 'partial_effective',
        label: '部分生效',
        tone: 'warn',
        detail: `已生效 ${smart} 台 · 等待联网/续租 ${awaiting} 台${failed > 0 ? ` · 失败 ${failed} 台` : ''}${pendingClients.length > 0 ? ` · DHCP 旧租约 ${pendingClients.length} 台` : ''}`,
        pendingClients,
        needsMigration: false,
        isBusy: false,
      }
    }
    if (pendingClients.length > 0 || hasPendingDhcpDevice || (smart === 0 && awaiting > 0)) {
      return {
        code: 'awaiting_clients',
        label: '等待客户端更新',
        tone: 'warn',
        detail: pendingClients.length > 0
          ? `主路由已下发网关配置，仍有 ${pendingClients.length} 台客户端等待 DHCP 续租更新`
          : awaiting > 0
            ? `主路由已下发网关配置，仍有 ${awaiting} 台设备等待更新或首次流量`
            : '主路由已下发网关配置，存在等待 DHCP 更新的设备',
        pendingClients,
        needsMigration: false,
        isBusy: false,
      }
    }
    return {
      code: 'deployed',
      label: '已部署',
      tone: 'ok',
      detail: `网关 ${deployment?.gateway || overview?.gateway?.lan_ip || '运行中'} 已就绪，设备自动接入智能分流`,
      pendingClients,
      needsMigration: false,
      isBusy: false,
    }
  }
  if (deployment?.can_restore ?? deployment?.canRestore) {
    return {
      code: 'restore_error',
      label: '恢复异常',
      tone: 'warn',
      detail: redact(deployment?.blocker_reason || '检测到未完成的部署记录，请在设置中核验或恢复'),
      pendingClients,
      needsMigration,
      isBusy: false,
    }
  }
  return {
    code: 'unknown',
    label: '状态未知',
    tone: 'neutral',
    detail: '未能识别当前网关部署状态，请点击刷新或核验',
    pendingClients,
    needsMigration,
    isBusy: false,
  }
}

export function mergeRouterInfo(
  deployment?: Deployment,
  settings?: WebSettings,
  overview?: WebOverview,
): RouterSettings {
  return {
    router_ip: deployment?.router_ip || deployment?.router || settings?.router_ip || overview?.router,
    router_model: deployment?.router_model || settings?.router_model || undefined,
    router_auth_mode: deployment?.router_auth_mode || settings?.router_auth_mode || 'none',
    keychain_saved: deployment?.keychain_saved ?? settings?.keychain_saved ?? false,
    default_policy: deployment?.default_policy || settings?.default_policy,
  }
}

export function resolveUnifiedIPv6Report(
  overview?: WebOverview,
  deployment?: Deployment,
  providers?: ProvidersResponse,
  quality?: Quality,
  settings?: WebSettings,
): IPv6StatusReport | undefined {
  return overview?.ipv6_status_report
    || deployment?.ipv6_status_report
    || providers?.ipv6_status_report
    || quality?.ipv6_status_report
    || settings?.ipv6_status_report
}

export function buildCapabilityMatrix(
  provider?: VPNProvider,
  providersResp?: ProvidersResponse,
  overview?: WebOverview,
  quality?: Quality,
): CapabilityCheckItem[] {
  const capsObj = !Array.isArray(provider?.capabilities) ? provider?.capabilities : undefined
  const capsList = Array.isArray(provider?.capabilities) ? provider.capabilities.map(s => s.toUpperCase()) : []
  const ipv6Report = resolveUnifiedIPv6Report(overview, undefined, providersResp, quality)
  const udpState = capsObj?.udp_state || providersResp?.udp_status
  const tcpOk = capsObj?.tcp ?? (capsList.includes('TCP') ? true : undefined)
  const ipv4Ok = capsObj?.ipv4 ?? (capsList.includes('IPV4') ? true : undefined)
  const v4Verified = !!(provider?.available && (tcpOk === true || ipv4Ok === true))

  // Probe state takes strict priority over static config flags.
  const udpItem: CapabilityCheckItem = udpState === 'verified'
    ? {
        key: 'udp_v4',
        label: 'UDP IPv4',
        status: 'verified',
        statusLabel: '已实测验证',
        tone: 'ok',
        detail: capsObj?.udp_detail || providersResp?.udp_detail || (capsObj?.udp_mapped_ip ? `DNS + STUN 中继映射 ${capsObj.udp_mapped_ip}` : 'SOCKS5 UDP 中继通过'),
      }
    : udpState === 'probe_failed'
      ? {
          key: 'udp_v4',
          label: 'UDP IPv4',
          status: 'failed',
          statusLabel: '探测失败',
          tone: 'danger',
          detail: capsObj?.udp_detail || providersResp?.udp_detail || 'UDP 探测失败，禁止静默放行',
        }
      : udpState === 'unsupported'
        ? {
            key: 'udp_v4',
            label: 'UDP IPv4',
            status: 'unsupported',
            statusLabel: '不支持',
            tone: 'warn',
            detail: capsObj?.udp_detail || providersResp?.udp_detail || '代理端点未通过 UDP 转发验证',
          }
        : capsObj?.udp === true
          ? {
              key: 'udp_v4',
              label: 'UDP IPv4',
              status: 'unverified',
              statusLabel: '未实测验证',
              tone: 'info',
              detail: '静态配置已允许 UDP，但尚未完成远程 DNS + STUN 中继实测',
            }
          : capsObj?.udp === false && udpState !== 'unknown'
            ? {
                key: 'udp_v4',
                label: 'UDP IPv4',
                status: 'unsupported',
                statusLabel: '不支持',
                tone: 'warn',
                detail: capsObj?.udp_detail || providersResp?.udp_detail || '代理端点未启用或不支持 UDP 转发',
              }
            : {
                key: 'udp_v4',
                label: 'UDP IPv4',
                status: 'unverified',
                statusLabel: '待检测',
                tone: 'neutral',
                detail: '尚未完成远程 UDP 往返校验',
              }

  const ipv6Code = ipv6Report?.vpn_code || ipv6Report?.code || capsObj?.ipv6_state
  const ipv6ProbeFailed = ipv6Code === 'probe_failed' || (!!quality?.vpn_ipv6_probe?.error && ipv6Code !== 'vpn_verified' && ipv6Code !== 'vpn_unsupported' && ipv6Code !== 'unsupported')
  const ipv6Item: CapabilityCheckItem = ipv6Code === 'vpn_verified'
    ? {
        key: 'tcp_v6',
        label: 'TCP IPv6',
        status: 'verified',
        statusLabel: '已实测验证',
        tone: 'ok',
        detail: `真实 IPv6 出口 ${ipv6Report?.egress_ip || capsObj?.ipv6_egress_ip || ''}${ipv6Report?.egress_asn ? ` (${ipv6Report.egress_asn})` : ''}`,
      }
    : ipv6ProbeFailed
      ? {
          key: 'tcp_v6',
          label: 'TCP IPv6',
          status: 'failed',
          statusLabel: '探测失败',
          tone: 'danger',
          detail: redact(quality?.vpn_ipv6_probe?.error || 'IPv6 出口探测失败（保留未知状态，不冒充成功）'),
        }
      : ipv6Code === 'vpn_unsupported' || ipv6Code === 'unsupported'
        ? {
            key: 'tcp_v6',
            label: 'TCP IPv6',
            status: 'unsupported',
            statusLabel: '不支持',
            tone: 'warn',
            detail: redact(capsObj?.ipv6_detail || ipv6Report?.summary || '上游代理无原生 IPv6 出口'),
          }
        : {
            key: 'tcp_v6',
            label: 'TCP IPv6',
            status: 'unverified',
            statusLabel: '未验证',
            tone: 'neutral',
            detail: redact(ipv6Report?.summary || '未确认原生 IPv6 VPN 出口能力'),
          }

  const dnsCap = (capsObj as { dns?: boolean } | undefined)?.dns
  const dnsHijack = overview?.dns?.hijack
  const dnsItem: CapabilityCheckItem = dnsCap === true
    ? {
        key: 'dns',
        label: 'DNS 转发',
        status: 'unverified',
        statusLabel: '配置支持（未单测）',
        tone: 'info',
        detail: `${overview?.dns?.upstream || '代理侧 DNS'}（仅配置标志为 true，尚未记录独立主动探测结果）`,
      }
    : {
        key: 'dns',
        label: 'DNS 转发',
        status: 'unverified',
        statusLabel: dnsHijack ? '未单测' : '未验证',
        tone: dnsHijack ? 'info' : 'neutral',
        detail: dnsHijack
          ? `Mihomo dns-hijack 运行中；上游 ${overview?.dns?.upstream || 'CN + Proxy DNS'}（DNS 转发尚未单独主动探测）`
          : '未确认代理侧 DNS 转发探测证据',
      }

  const v4Probed = !!(v4Verified && (quality?.vpn_ip || quality?.vpn_ms !== undefined))
  return [
    {
      key: 'tcp_v4',
      label: 'TCP IPv4',
      status: v4Probed ? 'verified' : v4Verified ? 'unverified' : provider ? 'failed' : 'unverified',
      statusLabel: v4Probed ? '已实测验证' : v4Verified ? '服务可用（未单测）' : provider ? '不可用' : '待检测',
      tone: v4Probed ? 'ok' : v4Verified ? 'info' : provider ? 'danger' : 'neutral',
      detail: v4Verified
        ? `当前出口 ${provider?.exit_ip || quality?.vpn_ip || '已连接'}${quality?.vpn_ms !== undefined ? ` · ${quality.vpn_ms} ms` : '（尚未记录延迟探测）'}`
        : '当前无可用 IPv4 VPN 代理出口',
    },
    udpItem,
    ipv6Item,
    {
      key: 'udp_v6',
      label: 'UDP IPv6',
      status: ipv6Code === 'vpn_unsupported' || ipv6Code === 'unsupported' ? 'unsupported' : 'unverified',
      statusLabel: ipv6Code === 'vpn_unsupported' || ipv6Code === 'unsupported' ? '不支持' : '未验证',
      tone: ipv6Code === 'vpn_unsupported' || ipv6Code === 'unsupported' ? 'warn' : 'neutral',
      detail: ipv6Code === 'vpn_unsupported' || ipv6Code === 'unsupported'
        ? '依赖上游原生 IPv6 出口；当前未支持，禁止静默回落直连'
        : ipv6Code === 'vpn_verified'
          ? 'TCP IPv6 已验证，但 UDP IPv6 尚未执行独立 STUN/QUIC 探测'
          : '未取得原生 IPv6 出口探测结果，无法判定 UDP IPv6 可用性',
    },
    dnsItem,
  ]
}

export function extractNetworkEvents(opts: {
  overview?: WebOverview
  deployment?: Deployment
  devices?: WebDevice[]
  logs?: WebLogs
}): NetworkEventItem[] {
  const events: NetworkEventItem[] = []
  const ipv6 = resolveUnifiedIPv6Report(opts.overview, opts.deployment)
  if (ipv6?.bypass_risk || ipv6?.code === 'bypass_risk') {
    events.push({
      id: 'ipv6-bypass-risk',
      timestamp: ipv6.checked_at,
      category: 'ipv6',
      level: 'warn',
      title: 'IPv6 存在绕行风险',
      message: ipv6.summary || '主路由管理 LAN IPv6 RA，且当前代理不支持原生 IPv6 出口。',
    })
  }

  if (opts.overview?.vpn_state && opts.overview.vpn_state !== 'effective') {
    events.push({
      id: `vpn-${opts.overview.vpn_state}`,
      category: 'vpn',
      level: opts.overview.vpn_state === 'stopped' || opts.overview.vpn_state === 'unavailable' ? 'error' : 'warn',
      title: `VPN 出口状态：${opts.overview.vpn_state_label || chineseState(opts.overview.vpn_state)}`,
      message: 'VPN 异常时系统保持安全策略，不将指定 VPN 流量静默回退至 DIRECT。',
    })
  }

  const conflicts = (opts.devices ?? []).filter(d => d.role === 'identity_conflict' || d.identity_group === 'identity_pending')
  if (conflicts.length > 0) {
    events.push({
      id: 'identity-conflicts',
      category: 'identity',
      level: 'warn',
      title: `${conflicts.length} 条设备身份待确认`,
      message: '检测到历史 MAC 或同址记录，未自动合并，请在终端管理中核验。',
      deviceId: conflicts[0]?.id,
    })
  }

  for (const op of (opts.logs?.operations ?? []).slice(0, 5)) {
    if (/deploy|restore|drain|redeploy|migrate|部署|解除|迁移|核验|恢复/i.test(op.kind)) {
      events.push({
        id: `op-${op.id}`,
        category: 'deployment',
        level: op.state === 'failed' ? 'error' : 'info',
        title: `网关任务：${op.kind}`,
        message: op.error ? redact(op.error) : `状态：${chineseState(op.state)}`,
      })
    }
  }

  if (opts.deployment?.last_deployed_at || opts.deployment?.deployed_at) {
    events.push({
      id: 'deploy-latest',
      timestamp: opts.deployment.last_deployed_at || opts.deployment.deployed_at,
      category: 'deployment',
      level: 'info',
      title: '最近网关部署记录',
      message: `${opts.deployment.deployment_state === 'deployed' ? '当前已部署' : chineseState(opts.deployment.deployment_state)} · 主路由 ${opts.deployment.router_model || opts.deployment.router_ip || '已识别'}`,
    })
  }

  for (const entry of (opts.logs?.entries ?? [])) {
    if (entry.source === 'lifecycle' || /新设备|join|enroll|identity|vpn|ipv6|deploy|restore/i.test(entry.message)) {
      if (events.length >= 12) break
      events.push({
        id: `log-${entry.timestamp || ''}-${events.length}`,
        timestamp: entry.timestamp,
        category: /ipv6/i.test(entry.message) ? 'ipv6'
          : /vpn|veee|socks|proxy/i.test(entry.message) ? 'vpn'
          : /mac|identity|conflict/i.test(entry.message) ? 'identity'
          : /device|enroll|新设备/i.test(entry.message) ? 'device'
          : 'deployment',
        level: entry.level,
        title: entry.source === 'lifecycle' ? '部署与生命周期事件' : (entry.level === 'error' ? '运行异常' : '网络状态变化'),
        message: redact(entry.message),
      })
    }
  }

  for (const warning of (opts.overview?.warnings ?? []).slice(0, 3)) {
    events.push({
      id: `warn-${warning.slice(0, 24)}`,
      category: 'vpn',
      level: 'warn',
      title: '运行提醒',
      message: redact(warning),
    })
  }

  return events.slice(0, 8)
}

export function isDiagnosticNoise(entry: LogEntry): boolean {
  return /MallocStackLogging: can't turn off malloc stack logging/i.test(entry.message)
    || /\[diagnostic\]/i.test(entry.message)
}

export function classifyLogEntry(entry: LogEntry): Exclude<LogCategory, 'all'>[] {
  if (isDiagnosticNoise(entry)) return ['diagnostic']
  const cats = new Set<Exclude<LogCategory, 'all'>>()
  const msg = entry.message.toLowerCase()
  const src = (entry.source || '').toLowerCase()
  if (entry.level === 'error' || entry.level === 'warn') cats.add('anomaly')
  if (/veee|vpn|socks5|proxy|provider|egress|foreign|reject/.test(msg) || src.includes('provider')) cats.add('vpn')
  if (/device|mac|enroll|identity|conflict|alias|192\.168\./.test(msg)) cats.add('device')
  if (src === 'lifecycle' || src === 'helper' || src === 'control' || src === 'gateway' || src === 'mihomo' || /deploy|restore|drain|migrate|dhcp|redeploy|dns|ipv6|tun|utun|route/.test(msg)) cats.add('gateway')
  if (cats.size === 0) cats.add('gateway')
  return [...cats]
}

export function summarizeLogMessage(message: string): string {
  const cleaned = redact(message).replace(/\s+/g, ' ').trim()
  const mihomoMsg = cleaned.match(/msg="([^"]+)"/)
  const core = mihomoMsg ? mihomoMsg[1] : cleaned
  return core.length > 96 ? `${core.slice(0, 95)}…` : core
}

export function elapsedDuration(start?: string): string {
  const seconds = start ? Math.floor((Date.now() - Date.parse(start)) / 1000) : NaN
  if (!Number.isFinite(seconds) || seconds < 0) return MISSING
  const days = Math.floor(seconds / 86400)
  const hrs = Math.floor((seconds % 86400) / 3600)
  const mins = Math.floor((seconds % 3600) / 60)
  const secs = seconds % 60
  const clock = [hrs, mins, secs].map(x => String(x).padStart(2, '0')).join(':')
  return days > 0 ? `${days}天 ${clock}` : clock
}

export function formatShortTime(iso?: string): string {
  if (!iso) return MISSING
  const t = Date.parse(iso)
  if (!Number.isFinite(t)) return iso
  return new Date(t).toLocaleTimeString('zh-CN', { hour12: false })
}

export function formatDateTime(iso?: string): string {
  if (!iso) return MISSING
  const t = Date.parse(iso)
  if (!Number.isFinite(t)) return iso
  return new Date(t).toLocaleString('zh-CN', { hour12: false })
}
