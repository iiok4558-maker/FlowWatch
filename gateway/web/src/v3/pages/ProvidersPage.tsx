import { useEffect, useState } from 'react'
import { webApi } from '../../api'
import { chineseState, useAction } from '../../DesktopUI'
import { useFlowWatch } from '../../state/FlowWatchContext'
import { buildCapabilityMatrix, formatDateTime, MISSING, redact } from '../../state/model'
import { Icon } from '../icons'
import { Badge, Card, EmptyState, FactsList, fmtRate, ReadBanner } from '../ui'

function providerKind(kind?: string): string {
  if (!kind) return MISSING
  return ({ socks5: 'SOCKS5', http: 'HTTP', tun: 'macOS VPN TUN', macos_vpn_tun: 'macOS VPN TUN' } as Record<string, string>)[kind.toLowerCase()] ?? kind
}

export function ProvidersPage() {
  const store = useFlowWatch()
  const data = store.providers.data
  const quality = store.quality.data
  const ipv6 = store.ipv6Report
  const [showAdd, setShowAdd] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [customName, setCustomName] = useState('')
  const [customKind, setCustomKind] = useState<'socks5' | 'http' | 'wireguard' | 'vless' | 'hysteria2'>('socks5')
  const [customServer, setCustomServer] = useState('127.0.0.1')
  const [customPort, setCustomPort] = useState('10808')
  const [customUser, setCustomUser] = useState('')
  const [customSecret, setCustomSecret] = useState('')
  const [keepSecret, setKeepSecret] = useState(false)
  const [saveKeychain, setSaveKeychain] = useState(false)
  const [wgClientV4, setWgClientV4] = useState('')
  const [wgClientV6, setWgClientV6] = useState('')
  const [wgPubKey, setWgPubKey] = useState('')
  const [wgAllowedIPs, setWgAllowedIPs] = useState('0.0.0.0/0, ::/0')
  const [sni, setSni] = useState('')
  const [vlessFlow, setVlessFlow] = useState('xtls-rprx-vision')
  const [hy2Obfs, setHy2Obfs] = useState('')
  const [hy2ObfsPass, setHy2ObfsPass] = useState('')
  const [formErr, setFormErr] = useState('')
  const [customList, setCustomList] = useState<Array<{ id: string; name: string; kind: string; server?: string; port?: number; has_secret?: boolean; config_revision?: number; selection_note?: string }>>([])
  const [v4Sel, setV4Sel] = useState('')
  const [v6Sel, setV6Sel] = useState('')
  const action = useAction(() => { void store.refreshSlice('providers'); void store.refreshSlice('quality'); void store.refreshSlice('overview') })

  const loadCustom = async () => {
    try {
      const res = await fetch('/api/v1/v2/providers/custom', { credentials: 'same-origin' })
      if (res.ok) {
        const d = await res.json()
        setCustomList(d.providers ?? [])
        setV4Sel(d.selection?.ipv4_provider_id ?? '')
        setV6Sel(d.selection?.ipv6_provider_id ?? '')
      }
    } catch { /* ignore */ }
  }

  useEffect(() => { void loadCustom() }, [])

  const resetForm = () => {
    setEditingId(null)
    setCustomName('')
    setCustomUser('')
    setCustomSecret('')
    setKeepSecret(false)
    setSaveKeychain(false)
    setWgClientV4('')
    setWgClientV6('')
    setWgPubKey('')
    setSni('')
    setHy2Obfs('')
    setHy2ObfsPass('')
    setFormErr('')
  }

  const providers = data?.providers ?? []
  const configuredId = data?.configured_provider_id ?? data?.active_provider_id
  const effectiveId = data?.effective_provider_id
  const effective = data?.effective_provider ?? providers.find(p => p.id === effectiveId)
  const caps = effective && !Array.isArray(effective.capabilities) ? effective.capabilities : undefined
  const checkedAt = effective?.last_checked_at || effective?.verified_at || data?.last_health_check_at
  const selectable = providers.filter(p => p.kind?.toLowerCase() !== 'tun' || p.tun?.verification_status === 'VERIFIED_EGRESS')
  const capabilities = buildCapabilityMatrix(effective, data, store.overview.data, quality)
  const liveVpn = store.trafficLive.data?.totals?.vpn
  const qState = store.quality.error ? 'failed' : quality?.state || (quality?.checked ? 'ok' : 'probing')
  const stopped = data?.gateway_state === 'stopped' || store.overview.data?.gateway?.state === 'stopped'

  const udpStatusLabel = caps?.udp_state === 'verified' || data?.udp_status === 'verified'
    ? '已实测可用'
    : caps?.udp_state === 'probe_failed' || data?.udp_status === 'probe_failed'
      ? '探测失败'
      : caps?.udp_state === 'unsupported' || data?.udp_status === 'unsupported'
        ? '不支持'
        : '待检测'
  const udpTone = udpStatusLabel === '已实测可用' ? 'ok' : udpStatusLabel === '探测失败' ? 'danger' : udpStatusLabel === '不支持' ? 'warn' : 'neutral'
  const exitIP = effective?.exit_ip || quality?.vpn_ip || ipv6?.egress_ip || MISSING
  const region = ipv6?.egress_loc || caps?.ipv6_egress_loc || MISSING
  const policyMode = store.overview.data?.policy_mode === 'cn_split' ? '国内直连 · 国外代理' : (store.overview.data?.policy_mode || '默认智能分流')

  return (
    <>
      <ReadBanner
        error={store.providers.error}
        loading={!data && store.providers.loading}
        hasData={!!data}
        lastUpdatedAt={store.providers.updatedAt}
        retry={() => { void store.refreshSlice('providers', { force: true }); void store.refreshSlice('quality', { force: true }) }}
      />
      {action.feedback}

      <div className="fw-grid-12 fw-grid-equal">
        {/* 普通视图：面向家庭用户的简洁出口状态 */}
        <div className="col-span-12">
          <Card
            title={
              <>
                当前 VPN 出口
                <Badge tone={effective?.available && !stopped ? 'ok' : stopped ? 'neutral' : 'warn'}>
                  {stopped ? '网关未运行' : effective?.available ? '健康可用' : '不可用 / 待检测'}
                </Badge>
              </>
            }
            subtitle={checkedAt ? `最后健康检测：${formatDateTime(checkedAt)}` : '等待健康检测结果'}
            action={
              <div className="fw-action-row">
                <button type="button" className="fw-btn fw-btn-sm" onClick={() => setShowAdd(v => !v)}>
                  {showAdd ? '收起添加' : '添加 VPN'}
                </button>
                <button type="button" className="fw-btn fw-btn-sm" disabled={action.pending || !data} onClick={() => void action.run(webApi.refreshProviders, '已触发出口服务刷新与能力探测。')}>
                  <Icon name="refresh" size={14} /> 刷新检测
                </button>
              </div>
            }
          >
            <div className="fw-kpi-row fw-kpi-row-4">
              <div className="fw-kpi"><span>当前 VPN 服务</span><strong style={{ fontSize: 16 }}>{effective?.name || (stopped ? '未运行' : MISSING)}</strong></div>
              <div className="fw-kpi"><span>当前出口协议</span><strong style={{ fontSize: 16 }}>{effective ? providerKind(effective.kind) : MISSING}</strong></div>
              <div className="fw-kpi"><span>出口 IP</span><strong className="fw-mono" style={{ fontSize: 15 }}>{exitIP}</strong></div>
              <div className="fw-kpi"><span>地区 / 实时下载</span><strong className="fw-mono" style={{ fontSize: 15 }}>{region} · {liveVpn ? fmtRate(liveVpn.download) : MISSING}</strong></div>
            </div>

            {showAdd && (
              <div className="fw-notice info" style={{ marginTop: 12 }}>
                <div className="fw-action-row" style={{ flexWrap: 'wrap', gap: 8 }}>
                  <input aria-label="VPN 名称" placeholder="服务名称" value={customName} onChange={e => setCustomName(e.target.value)} style={{ minWidth: 150 }} />
                  <select aria-label="VPN 协议类型" value={customKind} onChange={e => { setCustomKind(e.target.value as typeof customKind); setFormErr('') }}>
                    <option value="socks5">SOCKS5</option>
                    <option value="http">HTTP CONNECT</option>
                    <option value="wireguard">WireGuard</option>
                    <option value="vless">VLESS</option>
                    <option value="hysteria2">Hysteria2</option>
                  </select>
                  <input aria-label="服务器地址" placeholder="服务器地址" value={customServer} onChange={e => setCustomServer(e.target.value)} style={{ width: 150 }} />
                  <input aria-label="端口" placeholder="端口" value={customPort} onChange={e => setCustomPort(e.target.value)} style={{ width: 80 }} />
                  {(customKind === 'socks5' || customKind === 'http') && (
                    <>
                      <input aria-label="用户名（可选）" placeholder="用户名（可选）" value={customUser} onChange={e => setCustomUser(e.target.value)} style={{ width: 130 }} />
                      <input aria-label="密码（可选）" type="password" placeholder="密码（可选）" value={customSecret} onChange={e => setCustomSecret(e.target.value)} style={{ width: 130 }} />
                    </>
                  )}
                  {customKind === 'wireguard' && (
                    <>
                      <input aria-label="服务端公钥" placeholder="服务端 Public Key *" value={wgPubKey} onChange={e => setWgPubKey(e.target.value)} style={{ width: 180 }} />
                      <input aria-label="客户端私钥" type="password" placeholder="客户端 Private Key *" value={customSecret} onChange={e => setCustomSecret(e.target.value)} style={{ width: 180 }} />
                      <input aria-label="本机隧道 IPv4" placeholder="隧道 IPv4（如 10.2.0.2）" value={wgClientV4} onChange={e => setWgClientV4(e.target.value)} style={{ width: 140 }} />
                      <input aria-label="本机隧道 IPv6" placeholder="隧道 IPv6（可选）" value={wgClientV6} onChange={e => setWgClientV6(e.target.value)} style={{ width: 160 }} />
                      <input aria-label="AllowedIPs" placeholder="AllowedIPs" value={wgAllowedIPs} onChange={e => setWgAllowedIPs(e.target.value)} style={{ width: 160 }} />
                    </>
                  )}
                  {customKind === 'vless' && (
                    <>
                      <input aria-label="VLESS UUID" type="password" placeholder="UUID *" value={customSecret} onChange={e => setCustomSecret(e.target.value)} style={{ width: 200 }} />
                      <input aria-label="SNI 域名" placeholder="SNI / ServerName" value={sni} onChange={e => setSni(e.target.value)} style={{ width: 150 }} />
                      <input aria-label="VLESS Flow" placeholder="flow (xtls-rprx-vision)" value={vlessFlow} onChange={e => setVlessFlow(e.target.value)} style={{ width: 160 }} />
                    </>
                  )}
                  {customKind === 'hysteria2' && (
                    <>
                      <input aria-label="Hysteria2 密码" type="password" placeholder="连接密码 *" value={customSecret} onChange={e => setCustomSecret(e.target.value)} style={{ width: 160 }} />
                      <input aria-label="SNI 域名" placeholder="SNI 域名" value={sni} onChange={e => setSni(e.target.value)} style={{ width: 150 }} />
                      <input aria-label="混淆模式" placeholder="obfs（可选，如 salamander）" value={hy2Obfs} onChange={e => setHy2Obfs(e.target.value)} style={{ width: 150 }} />
                      {hy2Obfs.trim() && (
                        <input aria-label="混淆密码" type="password" placeholder="obfs-password *" value={hy2ObfsPass} onChange={e => setHy2ObfsPass(e.target.value)} style={{ width: 150 }} />
                      )}
                    </>
                  )}
                </div>
                <div className="fw-action-row" style={{ marginTop: 8, gap: 12, flexWrap: 'wrap' }}>
                  <label className="fw-sub" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                    <input type="checkbox" checked={saveKeychain} onChange={e => setSaveKeychain(e.target.checked)} /> 保存凭据至 macOS 钥匙串
                  </label>
                  {editingId && (
                    <label className="fw-sub" style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                      <input type="checkbox" checked={keepSecret} onChange={e => setKeepSecret(e.target.checked)} /> 保留原有凭据
                    </label>
                  )}
                  <button
                    type="button"
                    className="fw-btn fw-btn-sm fw-btn-primary"
                    disabled={action.pending}
                    onClick={() => {
                      const missing: string[] = []
                      if (!customName.trim()) missing.push('服务名称')
                      if (!customServer.trim()) missing.push('服务器地址')
                      if (!(Number(customPort) >= 1 && Number(customPort) <= 65535)) missing.push('有效端口(1-65535)')
                      if (customKind === 'wireguard') {
                        if (!wgPubKey.trim()) missing.push('服务端公钥')
                        if (!customSecret.trim() && !keepSecret) missing.push('客户端私钥')
                      } else if ((customKind === 'vless' || customKind === 'hysteria2') && !customSecret.trim() && !keepSecret) {
                        missing.push(customKind === 'vless' ? 'UUID' : '连接密码')
                      } else if (customKind === 'hysteria2' && hy2Obfs.trim() && !hy2ObfsPass.trim()) {
                        missing.push('混淆密码')
                      }
                      if (missing.length > 0) {
                        setFormErr(`缺少必填字段：${missing.join('、')}`)
                        return
                      }
                      setFormErr('')
                      const id = editingId || `custom-${Date.now()}`
                      const payload: Record<string, unknown> = {
                        id,
                        name: customName.trim(),
                        kind: customKind,
                        server: customServer.trim(),
                        port: Number(customPort),
                        username: customUser.trim() || undefined,
                        secret: customSecret || undefined,
                        keep_existing_secret: keepSecret,
                        save_to_keychain: saveKeychain,
                        enabled: true,
                      }
                      if (customKind === 'wireguard') {
                        payload.native = {
                          client_ipv4: wgClientV4.trim() || undefined,
                          client_ipv6: wgClientV6.trim() || undefined,
                          public_key: wgPubKey.trim(),
                          allowed_ips: wgAllowedIPs.split(',').map(s => s.trim()).filter(Boolean),
                          udp: true,
                          ip_version: 'dual',
                        }
                      } else if (customKind === 'vless') {
                        payload.native = {
                          sni: sni.trim() || undefined,
                          flow: vlessFlow.trim() || undefined,
                          packet_encoding: 'xudp',
                          tls: true,
                          udp: true,
                          ip_version: 'dual',
                        }
                      } else if (customKind === 'hysteria2') {
                        if (hy2ObfsPass.trim()) payload.obfs_password = hy2ObfsPass.trim()
                        payload.native = {
                          sni: sni.trim() || undefined,
                          obfs: hy2Obfs.trim() || undefined,
                          udp: true,
                          ip_version: 'dual',
                        }
                      }
                      void action.run(async () => {
                        const res = await fetch('/api/v1/v2/providers/custom', {
                          method: 'POST',
                          headers: { 'Content-Type': 'application/json' },
                          credentials: 'same-origin',
                          body: JSON.stringify(payload),
                        })
                        if (!res.ok) {
                          const e = await res.json().catch(() => ({}))
                          setFormErr(e?.error?.message || '保存 VPN 配置失败')
                          throw new Error(e?.error?.message || '保存 VPN 配置失败')
                        }
                        resetForm()
                        setShowAdd(false)
                        await loadCustom()
                      }, '已保存配置（凭据仅用于运行态/钥匙串，不会回显或写入普通配置文件；生效前仍需服务端真实探测）。')
                    }}
                  >
                    保存配置
                  </button>
                  <button type="button" className="fw-btn fw-btn-sm" onClick={() => { resetForm(); setShowAdd(false) }}>取消</button>
                </div>
                {formErr && <p style={{ color: 'var(--fw-danger, #dc2626)', fontSize: 12, margin: '6px 0 0' }}>{formErr}</p>}
                {customList.length > 0 && (
                  <div className="fw-action-row" style={{ marginTop: 8, flexWrap: 'wrap', gap: 8 }}>
                    <span className="fw-sub">已保存自定义服务：</span>
                    {customList.map(c => (
                      <span key={c.id} className="fw-sub">
                        {c.name} ({c.kind}){c.selection_note ? `·${c.selection_note}` : ''}
                        <button type="button" className="fw-btn fw-btn-sm" style={{ marginLeft: 4 }} onClick={() => {
                          setEditingId(c.id); setCustomName(c.name); setCustomKind(c.kind as typeof customKind)
                          setCustomServer(c.server || ''); setCustomPort(String(c.port || '')); setKeepSecret(!!c.has_secret)
                          setCustomSecret(''); setFormErr('')
                        }}>编辑</button>
                        <button type="button" className="fw-btn fw-btn-sm" style={{ marginLeft: 4 }} onClick={() => void action.run(async () => {
                          const res = await fetch(`/api/v1/v2/providers/custom/${encodeURIComponent(c.id)}`, { method: 'DELETE', credentials: 'same-origin' })
                          const body = await res.json().catch(() => ({}))
                          if (!res.ok || body?.ok === false) {
                            const msg = body?.error?.message || `删除 VPN 失败（HTTP ${res.status}）`
                            setFormErr(msg)
                            throw new Error(msg)
                          }
                          setFormErr('')
                          await loadCustom()
                        }, '已删除自定义 VPN 及对应凭据（活跃出口已受控切换为 REJECT）。')}>删除</button>
                      </span>
                    ))}
                    <button type="button" className="fw-btn fw-btn-sm" onClick={() => void action.run(async () => {
                      const res = await fetch('/api/v1/v2/providers/selection', {
                        method: 'POST', headers: { 'Content-Type': 'application/json' }, credentials: 'same-origin',
                        body: JSON.stringify({ ipv4_provider_id: v4Sel, ipv6_provider_id: v6Sel }),
                      })
                      const body = await res.json().catch(() => ({}))
                      if (!res.ok) {
                        const rbNote = body?.runtime_status?.rolled_back
                          ? '（已自动回滚并保留原出口）'
                          : body?.recovery_required
                            ? '（回滚失败，状态为 RECOVERY_REQUIRED）'
                            : '（原出口保持不变）'
                        const msg = `${body?.error?.message || `应用出口选择失败（HTTP ${res.status}）`}${rbNote}`
                        setFormErr(msg)
                        throw new Error(msg)
                      }
                      setFormErr('')
                      await loadCustom()
                    }, '已提交 IPv4/IPv6 出口选择（仅当服务端真实探测通过后才标记为已生效）。')}>应用双栈选择</button>
                  </div>
                )}
                <p className="fw-sub" style={{ margin: '6px 0 0' }}>支持 SOCKS5、HTTP CONNECT、WireGuard、VLESS、Hysteria2；保存不会自动宣称已生效，必须通过服务端真实探测。</p>
              </div>
            )}

            {selectable.length > 0 && (
              <div className="fw-toolbar" style={{ marginBottom: 0 }}>
                <label className="fw-action-row">
                  <span className="fw-sub">切换出口协议</span>
                  <select
                    aria-label="切换出口协议"
                    value={configuredId || effectiveId || ''}
                    disabled={action.pending}
                    onChange={e => {
                      const id = e.target.value
                      if (id) void action.run(() => webApi.selectProvider(id), '已验证并切换出口协议。')
                    }}
                  >
                    <option value="" disabled>选择可用服务与协议</option>
                    {selectable.map(p => (
                      <option key={p.id} value={p.id}>
                        {`${p.name || p.kind || 'VPN 服务'} · ${p.protocol_label || providerKind(p.kind)}${p.available ? '' : '（不可用）'}`}
                      </option>
                    ))}
                  </select>
                </label>
                <span className="fw-sub">安全策略：VPN 异常时禁止静默回退至 DIRECT。</span>
              </div>
            )}
          </Card>
        </div>

        <div className="col-span-6">
          <Card title="出口运行状态" subtitle="普通视图隐藏底层探测键名，只展示核心结论" className="fw-card-fill">
            <FactsList rows={[
              ['出口状态', <Badge tone={effective?.available && !stopped ? 'ok' : stopped ? 'neutral' : 'warn'}>{stopped ? '未运行' : effective?.available ? '已连接' : '待核验'}</Badge>],
              ['连接质量', qState === 'ok' ? '正常' : qState === 'probing' ? '探测中' : qState === 'stopped' ? '未运行' : '异常 / 降级'],
              ['分流策略', policyMode],
              ['UDP 转发状态', <Badge tone={udpTone}>{udpStatusLabel}</Badge>],
              ['IPv6 实际状态', <Badge tone={ipv6?.code === 'vpn_verified' ? 'ok' : ipv6?.bypass_risk ? 'warn' : 'neutral'}>{ipv6?.label || '未验证'}</Badge>],
              ['最后健康检测', <span className="fw-mono">{formatDateTime(checkedAt)}</span>],
            ]} />
            {ipv6?.bypass_risk && (
              <div className="fw-notice warn" style={{ marginBottom: 0 }}>
                <strong>IPv6 绕行风险：</strong>{ipv6.summary}
              </div>
            )}
          </Card>
        </div>

        <div className="col-span-6">
          <Card title="已发现的出口服务" subtitle="未验证的外部 TUN 不会被误选为可用出口" className="fw-card-fill">
            {data?.services?.length ? (
              <div className="fw-table-wrap">
                <table className="fw-table">
                  <thead>
                    <tr>
                      <th>服务</th>
                      <th>协议</th>
                      <th className="center">状态</th>
                    </tr>
                  </thead>
                  <tbody>
                    {data.services.map(svc => {
                      const first = svc.protocols[0]
                      return (
                        <tr key={svc.service_key}>
                          <th scope="row">
                            {svc.name || first?.name || 'VPN 服务'}
                            {svc.active_connection && <small>当前生效出口</small>}
                          </th>
                          <td>{svc.protocols.map(p => `${p.protocol_label || providerKind(p.kind)}${p.id === effectiveId ? '（生效）' : p.id === configuredId ? '（已选）' : ''}`).join(' / ')}</td>
                          <td className="center"><Badge tone={svc.available ? 'ok' : 'neutral'}>{svc.available ? '可用' : chineseState(first?.state)}</Badge></td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            ) : providers.length ? (
              <div className="fw-table-wrap">
                <table className="fw-table">
                  <thead>
                    <tr><th>服务名称</th><th>协议</th><th className="center">状态</th></tr>
                  </thead>
                  <tbody>
                    {providers.map(p => (
                      <tr key={p.id}>
                        <th scope="row">{p.name || p.kind || 'VPN 服务'}{p.id === effectiveId && <small>当前生效</small>}</th>
                        <td>{p.protocol_label || providerKind(p.kind)}</td>
                        <td className="center"><Badge tone={p.available ? 'ok' : 'neutral'}>{p.available ? '可用' : chineseState(p.state)}</Badge></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <EmptyState title="尚未发现可用的出口服务" description="请确认代理客户端运行后点击“刷新检测”。" />
            )}
          </Card>
        </div>

        {/* 高级诊断区（默认折叠，保留全部原始能力字段与矩阵） */}
        <div className="col-span-12">
          <details className="fw-card fw-fold">
            <summary>高级诊断（能力探测矩阵与原始技术字段）</summary>
            <div className="fw-cap-grid" style={{ marginTop: 12, marginBottom: 14 }}>
              {capabilities.map(cap => (
                <div key={cap.key} className="fw-cap-item">
                  <div className="fw-cap-item-head">
                    <span>{cap.label}</span>
                    <Badge tone={cap.tone}>{cap.statusLabel}</Badge>
                  </div>
                  <p>{cap.detail}</p>
                </div>
              ))}
            </div>
            <div className="fw-grid-12">
              <div className="col-span-6">
                <FactsList rows={[
                  ['UDP_STATE', <span className="fw-mono">{caps?.udp_state || data?.udp_status || MISSING}</span>],
                  ['UDP_RELAY_ADDR', <span className="fw-mono">{caps?.udp_relay_addr || MISSING}</span>],
                  ['UDP_MAPPED_IP', <span className="fw-mono">{caps?.udp_mapped_ip || MISSING}</span>],
                  ['UDP_RTT_MS', <span className="fw-mono">{caps?.udp_rtt_ms !== undefined ? `${caps.udp_rtt_ms} ms` : MISSING}</span>],
                  ['端点监听地址', <span className="fw-mono">{(data?.services?.[0]?.protocols ?? []).map(p => typeof p.endpoint === 'string' ? p.endpoint : p.endpoint?.host ? `${p.endpoint.host}:${p.endpoint.port ?? ''}` : '').filter(Boolean).join(' / ') || MISSING}</span>],
                ]} />
              </div>
              <div className="col-span-6">
                <FactsList rows={[
                  ['IPV6_EGRESS_IP', <span className="fw-mono">{caps?.ipv6_egress_ip || ipv6?.egress_ip || MISSING}</span>],
                  ['IPV6_EGRESS_ASN', <span className="fw-mono">{caps?.ipv6_egress_asn || ipv6?.egress_asn || MISSING}</span>],
                  ['IPV6_EGRESS_LOC', <span className="fw-mono">{caps?.ipv6_egress_loc || ipv6?.egress_loc || MISSING}</span>],
                  ['主路由 ICMP / 国内 / VPN', <span className="fw-mono">{quality?.router_ms ?? MISSING} ms / {quality?.domestic_ms ?? MISSING} ms / {quality?.vpn_ms ?? MISSING} ms</span>],
                  ['本机直连 IPv6 / 探测误差', <span className="fw-mono">{quality?.direct_ipv6 || MISSING}{quality?.vpn_ipv6_probe?.stage ? ` (${redact(quality.vpn_ipv6_probe.stage)})` : ''}</span>],
                ]} />
              </div>
            </div>
          </details>
        </div>
      </div>
    </>
  )
}
