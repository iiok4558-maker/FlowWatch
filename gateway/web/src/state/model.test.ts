import { describe, expect, it } from 'vitest'
import {
  buildCapabilityMatrix,
  classifyLogEntry,
  deriveDeploymentStatus,
  deriveDeviceCounts,
  extractNetworkEvents,
  getDeviceDimensions,
  mergeRouterInfo,
  redact,
} from './model'

describe('V3 unified state model', () => {
  it('separates device presence, policy, and effective status cleanly', () => {
    const onlineSplit = getDeviceDimensions({
      id: 'd1', presence: 'online', policy_source: 'DEFAULT_SMART_SPLIT', effective_state: 'smart_split',
    })
    expect(onlineSplit.presence.label).toBe('在线')
    expect(onlineSplit.policy.label).toBe('VPN 智能分流')
    expect(onlineSplit.effective.label).toBe('已生效')

    const manualDirect = getDeviceDimensions({
      id: 'd2', presence: 'online', policy_source: 'MANUAL_DIRECT', effective_state: 'pending_dhcp', pending_reason: 'awaiting_dhcp_lease',
    })
    expect(manualDirect.policy.label).toBe('手动直连')
    expect(manualDirect.effective.label).toBe('等待地址续租')

    const conflict = getDeviceDimensions({
      id: 'd3', presence: 'unknown', role: 'identity_conflict', pending_reason: 'identity_conflict',
    })
    expect(conflict.presence.label).toBe('未知')
    expect(conflict.policy.label).toBe('暂停管理')
    expect(conflict.effective.label).toBe('身份待确认')

    const protectedDev = getDeviceDimensions({
      id: 'd4', presence: 'online', role: 'main_router', protected: true, policy_source: 'PROTECTED',
    })
    expect(protectedDev.policy.label).toBe('受保护设备')
    expect(protectedDev.effective.label).toBe('已保护')
  })

  it('derives all 8 deployment states plus unknown and rejects stale legacy overrides', () => {
    // Missing evidence must be unknown, never undeployed.
    expect(deriveDeploymentStatus(undefined, undefined, undefined).code).toBe('unknown')
    // Authoritative undeployed beats legacy Chinese '已部署'.
    expect(deriveDeploymentStatus({ state: '已部署', deployment_state: 'undeployed', message: '', details: [], canDeploy: true }).code).toBe('undeployed')
    // Overview deploying without deployment object still reports deploying.
    expect(deriveDeploymentStatus(undefined, { deployment_state: 'deploying' }).code).toBe('deploying')
    // Restoring direction reports draining instead of deploying.
    expect(deriveDeploymentStatus({ state: 'busy', phase: 'restoring', message: '', details: [], canDeploy: false }).code).toBe('draining')
    // Backend returns deployment_state='deploying' + phase='busy' for restore too: without pendingDirection, show neutral busy label.
    expect(deriveDeploymentStatus({ state: 'busy', phase: 'busy', deployment_state: 'deploying', message: '', details: [], canDeploy: false }).label).toBe('正在处理网关变更')
    expect(deriveDeploymentStatus({ state: 'busy', phase: 'busy', deployment_state: 'deploying', message: '', details: [], canDeploy: false, current_step: '应用 DHCP' }).label).toBe('正在处理网关变更')
    // Restore step keyword with phase='busy' routes to draining and redacts credentials in current_step.
    const stepDraining = deriveDeploymentStatus({ state: 'busy', phase: 'busy', deployment_state: 'deploying', current_step: '正在解除网关 token=rawsecret999', message: '', details: [], canDeploy: false })
    expect(stepDraining.code).toBe('draining')
    expect(stepDraining.detail).not.toContain('rawsecret999')
    // pending_dhcp on a device triggers awaiting_clients without printing "0 台".
    const waitingDhcp = deriveDeploymentStatus({ state: 'deployed', deployment_state: 'deployed', message: '', details: [], canDeploy: false }, undefined, { smart_split: 0, awaiting_network: 0, failed: 0 }, [{ id: 'd1', effective_state: 'pending_dhcp' }])
    expect(waitingDhcp.code).toBe('awaiting_clients')
    expect(waitingDhcp.detail).toContain('存在等待 DHCP 更新的设备')
    expect(waitingDhcp.detail).not.toContain('0 台')
    expect(deriveDeploymentStatus({ state: 'deployed', deployment_state: 'deployed', message: '', details: [], canDeploy: false }, undefined, { smart_split: 5, awaiting_network: 2, failed: 0 }).code).toBe('partial_effective')
    expect(deriveDeploymentStatus({ state: 'draining', deployment_state: 'draining', message: '', details: [], canDeploy: false }).code).toBe('draining')
    expect(deriveDeploymentStatus({ state: 'pending_verification', deployment_state: 'pending_verification', message: '', details: [], canDeploy: false }).code).toBe('deploy_error')
    expect(deriveDeploymentStatus({ state: 'recovery_required', deployment_state: 'recovery_required', message: '', details: [], canDeploy: false }).code).toBe('restore_error')
    // Recovery diffs while undeployed surface restore_error.
    expect(deriveDeploymentStatus({ state: 'undeployed', deployment_state: 'undeployed', message: '', details: [], canDeploy: true, reconciliation: { diffs: ['DHCP 差异'] } }).code).toBe('restore_error')
  })

  it('computes disjoint device counts matching backend totals', () => {
    const counts = deriveDeviceCounts([
      { id: '1', presence: 'online', identity_group: 'current', policy_source: 'DEFAULT_SMART_SPLIT', effective_state: 'smart_split', enrollment_state: 'enrolled_smart_split' },
      { id: '2', presence: 'offline', identity_group: 'history', policy_source: 'MANUAL_DIRECT', enrollment_state: 'pending' },
      { id: '3', role: 'identity_conflict', identity_group: 'identity_pending', protected: true },
      { id: '4', role: 'main_router', identity_group: 'protected', protected: true },
    ])
    expect(counts.current_clients + counts.history_offline + counts.identity_pending + counts.protected_count).toBe(counts.total_records)
    expect(counts.total_records).toBe(4)
  })

  it('merges empty settings.router_model from deployment response', () => {
    const info = mergeRouterInfo(
      { state: 'deployed', message: '', details: [], canDeploy: false, router_ip: '192.0.2.1', router_model: 'TL-XDR6010易展版', keychain_saved: false },
      { router_ip: '192.0.2.1', router_model: '' },
    )
    expect(info.router_model).toBe('TL-XDR6010易展版')
  })

  it('builds honest 5-row VPN capability matrix prioritizing probe state over static flags', () => {
    const matrix = buildCapabilityMatrix(
      {
        id: 'veee', available: true, exit_ip: '203.0.113.17',
        capabilities: { tcp: true, udp: true, udp_state: 'verified', ipv4: true, ipv6: false, ipv6_state: 'unsupported' },
      },
      { udp_status: 'verified', ipv6_status_report: { code: 'bypass_risk', label: 'IPv6 存在绕行风险', vpn_code: 'vpn_unsupported', bypass_risk: true } },
      { dns: { hijack: true, upstream: '223.5.5.5' } },
    )
    expect(matrix).toHaveLength(5)
    // Without quality probe data, TCP IPv4 stays unverified service-available rather than claiming active probe.
    expect(matrix.find(i => i.key === 'tcp_v4')?.status).toBe('unverified')
    expect(matrix.find(i => i.key === 'udp_v4')?.status).toBe('verified')
    expect(matrix.find(i => i.key === 'tcp_v6')?.status).toBe('unsupported')
    expect(matrix.find(i => i.key === 'udp_v6')?.status).toBe('unsupported')
    expect(matrix.find(i => i.key === 'dns')?.status).toBe('unverified')

    // With quality probe data, TCP IPv4 reports verified; boolean dns flag alone stays unverified.
    const probed = buildCapabilityMatrix(
      { id: 'v2', available: true, capabilities: { tcp: true, udp: true, udp_state: 'unknown', ipv4: true, ipv6: false, dns: true } as any },
      { udp_status: 'unknown' },
      undefined,
      { vpn_ip: '203.0.113.17', vpn_ms: 820, vpn_ipv6_probe: { stage: 'tls_handshake', error: 'EOF' } },
    )
    expect(probed.find(i => i.key === 'tcp_v4')?.status).toBe('verified')
    expect(probed.find(i => i.key === 'udp_v4')?.status).toBe('unverified')
    expect(probed.find(i => i.key === 'tcp_v6')?.status).toBe('failed')
    expect(probed.find(i => i.key === 'udp_v6')?.status).toBe('unverified')
    expect(probed.find(i => i.key === 'dns')?.status).toBe('unverified')
  })

  it('redacts sensitive tokens and categorizes logs properly', () => {
    expect(redact('token=secret123 stok=abc authorization: Bearer xyz')).not.toMatch(/secret123|abc|xyz/)
    expect(classifyLogEntry({ source: 'mihomo', level: 'error', message: 'UDP dial failed' })).toContain('anomaly')
    expect(classifyLogEntry({ source: 'lifecycle', level: 'info', message: 'deploy finished' })).toContain('gateway')
    expect(classifyLogEntry({ source: 'control', level: 'warn', message: "MallocStackLogging: can't turn off malloc stack logging" })).toEqual(['diagnostic'])
    const events = extractNetworkEvents({
      overview: { ipv6_status_report: { code: 'bypass_risk', label: 'IPv6 存在绕行风险', bypass_risk: true } },
      devices: [{ id: 'c1', role: 'identity_conflict', identity_group: 'identity_pending' }],
      logs: { operations: [{ id: 'op-zh-1', kind: '一键部署统一 DHCP', state: 'succeeded' }] },
    })
    expect(events.some(e => e.category === 'ipv6')).toBe(true)
    expect(events.some(e => e.title.includes('一键部署统一 DHCP'))).toBe(true)
    expect(events.some(e => e.category === 'identity')).toBe(true)
  })
})
