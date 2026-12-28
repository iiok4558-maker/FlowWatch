import { useEffect, useState } from 'react'
import { GatewayManagement } from '../components/GatewayManagement'
import { Badge, Card } from '../ui'

interface RouterCompatGuide {
  router_url?: string
  gateway_ip?: string
  dns_server?: string
  suggested_pool?: string
  lan_prefix?: string
  ipv6_instruction?: string
  steps?: string[]
}

interface RouterCompatReport {
  adapter_id: string
  deployment_mode: 'full_auto' | 'partial_auto' | 'guided_manual' | 'already_configured'
  mode_label: string
  router_ip?: string
  vendor: string
  model: string
  firmware?: string
  supports_auto_apply: boolean
  supports_auto_revert: boolean
  missing_items?: string[]
  note?: string
  guide?: RouterCompatGuide
}

export function DeploymentPage() {
  const [compat, setCompat] = useState<RouterCompatReport | null>(null)
  const [copied, setCopied] = useState(false)

  useEffect(() => {
    let active = true
    void fetch('/api/v1/v2/router/compatibility', { credentials: 'same-origin' })
      .then(res => (res.ok ? res.json() : null))
      .then((data: RouterCompatReport | null) => {
        if (active && data && data.deployment_mode) setCompat(data)
      })
      .catch(() => {})
    return () => { active = false }
  }, [])

  const copyGuide = () => {
    if (!compat?.guide) return
    const text = [
      `路由器地址: ${compat.guide.router_url || '-'}`,
      `默认网关 (Option 3): ${compat.guide.gateway_ip || '-'}`,
      `DNS (Option 6): ${compat.guide.dns_server || '-'}`,
      `建议地址池: ${compat.guide.suggested_pool || '-'}`,
      compat.guide.ipv6_instruction ? `IPv6: ${compat.guide.ipv6_instruction}` : '',
    ].filter(Boolean).join('\n')
    void navigator.clipboard?.writeText(text).then(() => {
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1800)
    })
  }

  return (
    <>
      <GatewayManagement />
      {compat && (
        <div style={{ marginTop: 14 }}>
          <Card
            title={
              <>
                路由器兼容性与自动化边界
                <Badge tone={compat.deployment_mode === 'full_auto' || compat.deployment_mode === 'already_configured' ? 'ok' : compat.deployment_mode === 'partial_auto' ? 'info' : 'warn'}>
                  {compat.mode_label}
                </Badge>
              </>
            }
            subtitle={`${compat.vendor} · ${compat.model}${compat.firmware ? ` (${compat.firmware})` : ''} · 自动部署：${compat.supports_auto_apply ? '支持' : '不支持'} · 自动恢复：${compat.supports_auto_revert ? '支持' : '手动'}`}
            action={compat.guide ? (
              <button type="button" className="fw-btn fw-btn-sm" onClick={copyGuide}>
                {copied ? '已复制参数' : '复制向导参数'}
              </button>
            ) : undefined}
          >
            {compat.note && <p className="fw-sub" style={{ marginTop: 0 }}>{compat.note}</p>}
            {compat.guide?.steps?.length ? (
              <ol style={{ margin: '6px 0 0', paddingLeft: 20, fontSize: 13 }}>
                {compat.guide.steps.map((step, i) => <li key={i}>{step}</li>)}
              </ol>
            ) : null}
            {compat.guide?.ipv6_instruction && (
              <div className="fw-notice info" style={{ marginTop: 10, marginBottom: 0 }}>
                <strong>IPv6 接管提示：</strong>{compat.guide.ipv6_instruction}
              </div>
            )}
          </Card>
        </div>
      )}
    </>
  )
}
