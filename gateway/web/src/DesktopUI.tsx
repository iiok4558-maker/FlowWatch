import { useEffect, useRef, useState } from 'react'
import { redact } from './state/model'
import type { ReactNode } from 'react'

export function Status({ children, tone = 'neutral' }: { children: ReactNode; tone?: 'ok' | 'warn' | 'neutral' }) {
  return <span className={`fw-status ${tone}`}><i />{children}</span>
}

export function chineseState(raw?: string): string {
  if (!raw) return '待确认'
  const key = raw.trim().toLowerCase()
  const map: Record<string, string> = {
    running: '运行中',
    'running (launchd)': '运行中（后台守护）',
    'running (foreground)': '运行中（前台）',
    'running (mihomo dns-hijack)': '运行中（智能接管）',
    stopped: '已停止',
    degraded: '已降级',
    draining: '解除中',
    deploying: '部署中',
    deployed: '已部署',
    undeployed: '未部署',
    idle: '未部署',
    restored: '未部署',
    pending_verification: '待核验',
    recovery_required: '异常待恢复',
    ready: '可用',
    active: '生效中',
    healthy: '正常',
    available: '可用',
    unavailable: '不可用',
    disabled: '已停用',
    enabled: '已启用',
    connected: '已连接',
    online: '在线',
    offline: '离线',
    unknown: '未知',
    direct: '直连',
    vpn: 'VPN',
    succeeded: '成功',
    failed: '失败',
    pending: '等待中',
    cn_split: '国内直连 · 国外代理',
    all: '全局代理',
    ok: '正常',
    probing: '采样中',
    stale: '已过期',
    error: '错误',
    warn: '警告',
    info: '信息',
    unverified_external_tun: '外部 TUN 未验证',
    no_external_vpn_tun: '未检测到外部 TUN',
    flowwatch_tun_ready: '已验证',
    verified_egress: '已验证出口',
  }
  return map[key] ?? raw
}

// Serialize refreshes across effect restarts, pause when hidden, and ignore
// stale callbacks after unmount or revision bumps.
export function useVisiblePoll(load: () => Promise<void>, interval: number, revision: number, enabled=true, delayed=false) {
  const task = useRef(load)
  const running = useRef<Promise<void> | undefined>(undefined)
  useEffect(() => { task.current = load })
  useEffect(() => {
    if (!enabled) return
    let active = true
    let busy = false
    let timer: number | undefined
    async function tick() {
      if (busy || document.hidden || !active) return
      busy = true
      try {
        if (running.current) await running.current
        if (active && !document.hidden) await (running.current = task.current())
      } finally {
        busy = false
        if (active && interval && !document.hidden) timer = window.setTimeout(tick, interval)
      }
    }
    function visibility() {
      window.clearTimeout(timer)
      if (!document.hidden) void tick()
    }
    document.addEventListener('visibilitychange', visibility)
    if (delayed) timer = window.setTimeout(tick, interval)
    else void tick()
    return () => {
      active = false
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', visibility)
    }
  }, [interval, revision, enabled, delayed])
}

export function useRead<T>(read: () => Promise<T>, interval = 0) {
  const [result, setResult] = useState<{ data?: T; error?: boolean }>({})
  const [revision, setRevision] = useState(0)
  const seq = useRef(0)
  useVisiblePoll(async () => {
    const id = ++seq.current
    try {
      const data = await read()
      if (id === seq.current) setResult({ data })
    } catch {
      if (id === seq.current) setResult(previous => ({ ...previous, error: true }))
    }
  }, interval, revision)
  return { ...result, refresh: () => setRevision(value => value + 1) }
}

export function useAction(refresh: () => void, failure = '操作失败，请检查网关或重试。') {
  const lock = useRef(false)
  const [pending, setPending] = useState(false)
  const [message, setMessage] = useState<{ text: string; failed: boolean }>()
  useEffect(() => {
    if (!message || message.failed) return
    const timer = window.setTimeout(() => setMessage(undefined), 6000)
    return () => window.clearTimeout(timer)
  }, [message])
  async function run<T>(action: () => Promise<T>, success: string | ((result: T) => string) = '操作已提交。') {
    if (lock.current) return
    lock.current = true
    setPending(true)
    setMessage(undefined)
    try {
      const result = await action()
      refresh()
      setMessage({ text: typeof success === 'function' ? success(result) : success, failed: false })
    } catch {
      setMessage({ text: failure, failed: true })
    } finally {
      lock.current = false
      setPending(false)
    }
  }
  return { run, pending, feedback: message && <p className={`fw-notice ${message.failed ? 'warn' : ''}`} role={message.failed ? 'alert' : 'status'}>{redact(message.text)}</p> }
}

export function ReadFeedback({ error, loading, retry }: { error?: boolean; loading: boolean; retry: () => void }) {
  if (error) return <div className="fw-notice warn" role="alert">数据暂时无法更新。<button onClick={retry}>重试</button></div>
  return loading ? <p className="fw-notice" role="status">正在读取数据…</p> : null
}
