import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { RequestError, webApi, type Deployment, type DeploymentAction } from '../api'
import type {
  BatchProxyResult,
  DeviceCounts,
  IPv6StatusReport,
  LedgerSnapshot,
  ProvidersResponse,
  Quality,
  RouterSettings,
  WebDevice,
  WebLogs,
  WebOverview,
  WebSettings,
} from '../types'
import {
  deriveDeploymentStatus,
  deriveDeviceCounts,
  mergeRouterInfo,
  redact,
  resolveUnifiedIPv6Report,
  type NavPageId,
  type ThroughputSample,
  type UnifiedDeploymentStatus,
} from './model'

export interface SliceState<T> {
  data?: T
  error?: boolean
  errorMessage?: string
  updatedAt?: number
  loading: boolean
}

export interface PendingDeploymentIntent {
  action: DeploymentAction
  enableAllAfterDeploy?: boolean
  operationId?: string
}

export interface DeploymentOpOutcome {
  ok: boolean
  needsAuth?: boolean
  previewData?: Deployment
  batchResult?: BatchProxyResult
  message?: string
  error?: string
}

export interface FlowWatchStoreValue {
  overview: SliceState<WebOverview>
  devices: SliceState<import('../types').WebDevices>
  deployment: SliceState<Deployment>
  providers: SliceState<ProvidersResponse>
  quality: SliceState<Quality>
  trafficLive: SliceState<LedgerSnapshot>
  traffic24h: SliceState<LedgerSnapshot>
  logs: SliceState<WebLogs>
  settings: SliceState<WebSettings>

  throughputHistory: ThroughputSample[]
  isDocumentHidden: boolean

  // Derived unified single-source models
  deviceList: WebDevice[]
  deviceById: Map<string, WebDevice>
  deviceByMac: Map<string, WebDevice>
  deviceCounts: Required<DeviceCounts>
  deploymentStatus: UnifiedDeploymentStatus
  routerInfo: RouterSettings
  ipv6Report?: IPv6StatusReport
  version: string

  // Store-level deployment lock & direction (persists across route changes)
  deploymentPending?: DeploymentAction
  deploymentDirection?: 'deploy' | 'restore' | 'other'
  deploymentPreview?: Deployment
  deploymentPreviewAt?: number
  deploymentAuthIntent?: PendingDeploymentIntent
  runDeploymentAction: (intent: PendingDeploymentIntent, authorized?: boolean) => Promise<DeploymentOpOutcome>
  clearDeploymentAuthIntent: () => void

  // Refresh & coordination actions
  refreshSlice: (key: SliceKey, opts?: { force?: boolean }) => Promise<void>
  refreshAllVisible: () => Promise<void>
  refreshAfterRename: () => Promise<void>
  refreshAfterPolicyChange: () => Promise<void>
  setDeploymentData: (next: Deployment) => void

  // Cross-page drawer coordination
  drawerDeviceId?: string
  openDeviceDrawer: (id: string) => void
  closeDeviceDrawer: () => void
}

export type SliceKey =
  | 'overview'
  | 'devices'
  | 'deployment'
  | 'providers'
  | 'quality'
  | 'trafficLive'
  | 'traffic24h'
  | 'logs'
  | 'settings'

const MAX_HISTORY_MS = 60 * 60 * 1000 // 1 hour
const MAX_HISTORY_SAMPLES = 920
const MAX_DEVICES_STALE_MS = 30_000
const PREVIEW_TTL_MS = 180_000 // Matches backend deployment.go preview validity window

const FlowWatchContext = createContext<FlowWatchStoreValue | null>(null)

function emptySlice<T>(): SliceState<T> {
  return { loading: true }
}

function makeOperationId(): string {
  if (globalThis.crypto?.randomUUID) return globalThis.crypto.randomUUID()
  const bytes = new Uint8Array(16)
  globalThis.crypto.getRandomValues(bytes)
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
}

function sanitizeMessage(text?: string): string {
  if (!text) return ''
  const cleaned = redact(text)
  return /legacy|\.json/i.test(cleaned) ? '' : cleaned
}

async function fetchLogsWithFallback(signal?: AbortSignal): Promise<WebLogs> {
  try {
    return await webApi.logs(signal)
  } catch (error) {
    if (error instanceof RequestError && [404, 405, 501].includes(error.status)) {
      const legacy = await webApi.diagnostics(signal)
      return {
        gateway: legacy?.logs?.gateway?.map(redact),
        control: legacy?.logs?.control?.map(redact),
        mihomo: legacy?.logs?.mihomo?.map(redact),
        helper: legacy?.logs?.helper?.map(redact),
        connections: legacy?.connections?.connections?.map(row => ({
          ...row,
          source_ip: String(row.metadata?.sourceIP ?? ''),
          destination: redact(String(row.metadata?.host || row.metadata?.destinationIP || '')),
          rule: row.rule ? redact(row.rule) : undefined,
        })),
        operations: legacy?.operations?.map(op => ({ ...op, error: op.error ? redact(op.error) : undefined })),
        errors: legacy?.connection_error ? [redact(legacy.connection_error)] : [],
      }
    }
    throw error
  }
}

export function FlowWatchProvider({
  activePage,
  initialVersion,
  children,
}: {
  activePage: NavPageId
  initialVersion: string
  children: ReactNode
}) {
  const [overview, setOverview] = useState<SliceState<WebOverview>>(emptySlice)
  const [devices, setDevices] = useState<SliceState<import('../types').WebDevices>>(emptySlice)
  const [deployment, setDeployment] = useState<SliceState<Deployment>>(emptySlice)
  const [providers, setProviders] = useState<SliceState<ProvidersResponse>>(emptySlice)
  const [quality, setQuality] = useState<SliceState<Quality>>(emptySlice)
  const [trafficLive, setTrafficLive] = useState<SliceState<LedgerSnapshot>>(emptySlice)
  const [traffic24h, setTraffic24h] = useState<SliceState<LedgerSnapshot>>(emptySlice)
  const [logs, setLogs] = useState<SliceState<WebLogs>>(emptySlice)
  const [settings, setSettings] = useState<SliceState<WebSettings>>(emptySlice)

  const [throughputHistory, setThroughputHistory] = useState<ThroughputSample[]>([])
  const [drawerDeviceId, setDrawerDeviceId] = useState<string>()
  const [isDocumentHidden, setIsDocumentHidden] = useState(() => (typeof document !== 'undefined' ? document.hidden : false))

  const [deploymentPending, setDeploymentPending] = useState<DeploymentAction>()
  const [deploymentDirection, setDeploymentDirection] = useState<'deploy' | 'restore' | 'other'>()
  const [deploymentPreview, setDeploymentPreview] = useState<Deployment>()
  const [deploymentPreviewAt, setDeploymentPreviewAt] = useState<number>()
  const [deploymentAuthIntent, setDeploymentAuthIntent] = useState<PendingDeploymentIntent>()

  const inflight = useRef<Partial<Record<SliceKey, Promise<void>>>>({})
  const controllers = useRef<Partial<Record<SliceKey, AbortController>>>({})
  const seqMap = useRef<Record<SliceKey, number>>({
    overview: 0, devices: 0, deployment: 0, providers: 0, quality: 0,
    trafficLive: 0, traffic24h: 0, logs: 0, settings: 0,
  })
  const lastSampleKeyRef = useRef<string | undefined>(undefined)
  const mounted = useRef(true)
  const activePageRef = useRef(activePage)
  const drawerRef = useRef(drawerDeviceId)
  const deployLocked = useRef(false)
  const devicesUpdatedRef = useRef<number | undefined>(undefined)
  const deploymentSliceRef = useRef<SliceState<Deployment>>(deployment)

  activePageRef.current = activePage
  drawerRef.current = drawerDeviceId
  devicesUpdatedRef.current = devices.updatedAt
  deploymentSliceRef.current = deployment

  useEffect(() => {
    if (!deploymentPreviewAt) return
    const remaining = PREVIEW_TTL_MS - (Date.now() - deploymentPreviewAt)
    if (remaining <= 0) {
      setDeploymentPreviewAt(undefined)
      return
    }
    const timer = window.setTimeout(() => {
      setDeploymentPreviewAt(undefined)
    }, remaining)
    return () => window.clearTimeout(timer)
  }, [deploymentPreviewAt])

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      Object.values(controllers.current).forEach(ctrl => ctrl?.abort())
      controllers.current = {}
      inflight.current = {}
    }
  }, [])

  const appendThroughput = useCallback((sample: ThroughputSample, dedupKey?: string) => {
    if (dedupKey && lastSampleKeyRef.current === dedupKey) return
    if (dedupKey) lastSampleKeyRef.current = dedupKey
    setThroughputHistory(prev => {
      const cutoff = sample.ts - MAX_HISTORY_MS
      const next = prev.filter(p => p.ts >= cutoff)
      next.push(sample)
      return next.length > MAX_HISTORY_SAMPLES ? next.slice(next.length - MAX_HISTORY_SAMPLES) : next
    })
  }, [])

  const abortSlice = useCallback((key: SliceKey) => {
    seqMap.current[key] += 1
    controllers.current[key]?.abort()
    delete controllers.current[key]
    delete inflight.current[key]
  }, [])

  const runSlice = useCallback((key: SliceKey, opts?: { force?: boolean }): Promise<void> => {
    if (opts?.force) {
      abortSlice(key)
    } else {
      const existing = inflight.current[key]
      if (existing) return existing
    }

    const seq = ++seqMap.current[key]
    const controller = new AbortController()
    controllers.current[key] = controller

    const task = (async () => {
      try {
        switch (key) {
          case 'overview': {
            const data = await webApi.overview(controller.signal)
            if (!mounted.current || seq !== seqMap.current.overview || controller.signal.aborted) return
            setOverview({ data, loading: false, error: false, updatedAt: Date.now() })
            break
          }
          case 'devices': {
            const data = await webApi.devices(controller.signal)
            if (!mounted.current || seq !== seqMap.current.devices || controller.signal.aborted) return
            setDevices({ data, loading: false, error: false, updatedAt: Date.now() })
            break
          }
          case 'deployment': {
            const data = await webApi.deployment(controller.signal)
            if (!mounted.current || seq !== seqMap.current.deployment || controller.signal.aborted) return
            setDeployment({ data, loading: false, error: false, updatedAt: Date.now() })
            break
          }
          case 'providers': {
            const data = await webApi.providers(controller.signal)
            if (!mounted.current || seq !== seqMap.current.providers || controller.signal.aborted) return
            setProviders({ data, loading: false, error: false, updatedAt: Date.now() })
            break
          }
          case 'quality': {
            const data = await webApi.quality(controller.signal)
            if (!mounted.current || seq !== seqMap.current.quality || controller.signal.aborted) return
            setQuality({ data, loading: false, error: false, updatedAt: Date.now() })
            break
          }
          case 'trafficLive': {
            const data = await webApi.traffic('live', controller.signal)
            if (!mounted.current || seq !== seqMap.current.trafficLive || controller.signal.aborted) return
            const now = Date.now()
            setTrafficLive({ data, loading: false, error: false, updatedAt: now })
            if (data.totals && data.measurement_state !== 'stopped' && data.gateway_state !== 'stopped') {
              const directRate = data.totals.direct
                ? (data.totals.direct.total ?? (data.totals.direct.download !== undefined && data.totals.direct.upload !== undefined ? data.totals.direct.download + data.totals.direct.upload : undefined))
                : undefined
              const vpnRate = data.totals.vpn
                ? (data.totals.vpn.total ?? (data.totals.vpn.download !== undefined && data.totals.vpn.upload !== undefined ? data.totals.vpn.download + data.totals.vpn.upload : undefined))
                : undefined
              appendThroughput({
                ts: now,
                download: data.totals.download,
                upload: data.totals.upload,
                directRate,
                vpnRate,
              }, data.sampled_at || undefined)
            }
            break
          }
          case 'traffic24h': {
            const data = await webApi.traffic('24h', controller.signal)
            if (!mounted.current || seq !== seqMap.current.traffic24h || controller.signal.aborted) return
            setTraffic24h({ data, loading: false, error: false, updatedAt: Date.now() })
            break
          }
          case 'logs': {
            const data = await fetchLogsWithFallback(controller.signal)
            if (!mounted.current || seq !== seqMap.current.logs || controller.signal.aborted) return
            setLogs({ data, loading: false, error: false, updatedAt: Date.now() })
            break
          }
          case 'settings': {
            const data = await webApi.settings(controller.signal)
            if (!mounted.current || seq !== seqMap.current.settings || controller.signal.aborted) return
            setSettings({ data, loading: false, error: false, updatedAt: Date.now() })
            break
          }
        }
      } catch (err) {
        if (!mounted.current || seq !== seqMap.current[key] || controller.signal.aborted) return
        if (err instanceof DOMException && err.name === 'AbortError') return
        const msg = sanitizeMessage(err instanceof Error ? err.message : '') || '数据暂时无法更新'
        const markErr = <T,>(prev: SliceState<T>): SliceState<T> => ({
          ...prev,
          loading: false,
          error: true,
          errorMessage: msg,
        })
        switch (key) {
          case 'overview': setOverview(markErr); break
          case 'devices': setDevices(markErr); break
          case 'deployment': setDeployment(markErr); break
          case 'providers': setProviders(markErr); break
          case 'quality': setQuality(markErr); break
          case 'trafficLive': setTrafficLive(markErr); break
          case 'traffic24h': setTraffic24h(markErr); break
          case 'logs': setLogs(markErr); break
          case 'settings': setSettings(markErr); break
        }
      } finally {
        if (seq === seqMap.current[key]) {
          delete inflight.current[key]
          delete controllers.current[key]
        }
      }
    })()

    inflight.current[key] = task
    return task
  }, [abortSlice, appendThroughput])

  const setDeploymentData = useCallback((next: Deployment) => {
    abortSlice('deployment')
    setDeployment({ data: next, loading: false, error: false, updatedAt: Date.now() })
  }, [abortSlice])

  const runDeploymentAction = useCallback(async (
    rawIntent: PendingDeploymentIntent,
    authorized = false,
  ): Promise<DeploymentOpOutcome> => {
    if (deployLocked.current) return { ok: false, error: '当前有网关操作正在执行，请稍候。' }
    const depSlice = deploymentSliceRef.current
    const depData = depSlice.data
    if (depSlice.error || !depData) {
      return { ok: false, error: '当前部署状态异常或读取失败，已阻止提交操作，请先刷新核验。' }
    }
    const ms = (depData.deployment_state || depData.machine_state || '').trim().toLowerCase()
    const ps = (depData.phase || '').trim().toLowerCase()
    const needsMig = !!(depData.needs_migration || ps === 'legacy' || ps === 'migration_required')
    const canRestoreNow = (depData.can_restore ?? depData.canRestore) === true
    const canConfirmRestoreNow = (depData.can_confirm_restore ?? depData.canConfirmRestore) === true
    const canCancelDrainNow = (depData.can_cancel_drain ?? depData.canCancelDrain) === true
    const canReconcileNow = (depData.can_reconcile ?? depData.canReconcile) === true
    const isBusyNow = ms === 'deploying' || ps === 'busy' || ps === 'deploying' || ps === 'restoring' || ps === 'undeploying'
    if (isBusyNow) {
      return { ok: false, error: '后台正在处理网关变更，请等待完成后再操作。' }
    }
    if (rawIntent.action === 'restore' && !canRestoreNow) {
      return { ok: false, error: '当前状态不允许解除部署，请刷新核验。' }
    }
    if (rawIntent.action === 'confirm_restored' && !canConfirmRestoreNow) {
      return { ok: false, error: '当前状态不允许归档恢复，请刷新核验。' }
    }
    if (rawIntent.action === 'cancel_drain' && !canCancelDrainNow) {
      return { ok: false, error: '当前状态不允许取消解除，请刷新核验。' }
    }
    if (rawIntent.action === 'reconcile' && !canReconcileNow) {
      return { ok: false, error: '当前状态不支持重新核验，请刷新后重试。' }
    }
    if (rawIntent.action === 'migrate' && (!needsMig || depData.migration_available === false)) {
      return { ok: false, error: '当前无需或暂不支持迁移历史快照。' }
    }
    if ((rawIntent.action === 'deploy' || rawIntent.action === 'preview') && (needsMig || !['undeployed', 'restored', 'idle'].includes(ms))) {
      return { ok: false, error: '当前部署状态缺失或已变化，无法发起新的部署或预览。' }
    }

    const intent: PendingDeploymentIntent = {
      ...rawIntent,
      operationId: rawIntent.operationId || (['deploy', 'restore', 'cancel_drain'].includes(rawIntent.action) ? makeOperationId() : undefined),
    }

    if (!authorized && intent.action !== 'deploy' && intent.action !== 'preview' && (depData.auth_required || depData.blocker_code === 'router_auth_required')) {
      setDeploymentAuthIntent(intent)
      return { ok: false, needsAuth: true }
    }

    deployLocked.current = true
    abortSlice('deployment')
    setDeploymentPending(intent.action)
    setDeploymentDirection(intent.action === 'deploy' ? 'deploy' : intent.action === 'restore' ? 'restore' : 'other')
    try {
      const next = await webApi.changeDeployment(intent.action, intent.operationId)
      if (!mounted.current) return { ok: false }

      if (intent.action === 'preview') {
        if (next.auth_required || next.blocker_code === 'router_auth_required') {
          setDeploymentPreview(undefined)
          setDeploymentPreviewAt(undefined)
          setDeploymentAuthIntent(intent)
          return { ok: false, needsAuth: true }
        }
        if (!(next.token || next.router || next.gateway || next.dhcp)) {
          setDeploymentPreview(undefined)
          setDeploymentPreviewAt(undefined)
          return { ok: false, error: sanitizeMessage(next.blocker_reason || next.message) || '未能读取有效配置预览，请重试。' }
        }
        const now = Date.now()
        setDeploymentPreview(next)
        setDeploymentPreviewAt(now)
        return { ok: true, previewData: next, message: '已读取最新配置预览。' }
      }

      if (next.auth_required && next.blocker_code === 'router_auth_required') {
        setDeploymentAuthIntent(intent)
        return { ok: false, needsAuth: true }
      }

      setDeploymentAuthIntent(undefined)
      setDeploymentData(next)

      if (intent.action === 'deploy' && intent.enableAllAfterDeploy) {
        try {
          const batch = await webApi.batchProxy({ enabled: true, all: true, reset_exceptions: true })
          await Promise.all([runSlice('devices', { force: true }), runSlice('overview', { force: true })])
          return {
            ok: true,
            batchResult: batch,
            message: `网关部署完成；默认分流应用结果：已生效 ${batch.effective} 台 · 等待 ${batch.pending} 台 · 失败 ${batch.failed} 台${batch.aborted ? ` · 未执行 ${batch.not_executed ?? 0} 台` : ''}。`,
          }
        } catch (batchErr) {
          await Promise.all([runSlice('devices', { force: true }), runSlice('overview', { force: true })])
          return {
            ok: true,
            error: `网关部署已提交，但批量开启默认分流失败：${sanitizeMessage(batchErr instanceof Error ? batchErr.message : '') || '请在设备页重试'}`,
          }
        }
      }

      await runSlice('overview', { force: true })
      if (intent.action === 'restore' || intent.action === 'confirm_restored') {
        setDeploymentPreview(undefined)
        setDeploymentPreviewAt(undefined)
      }
      return { ok: true, message: '操作已提交，状态已刷新。' }
    } catch (err) {
      if (err instanceof RequestError && err.code === 'router_auth_required') {
        if (intent.action === 'preview') {
          setDeploymentPreview(undefined)
          setDeploymentPreviewAt(undefined)
        }
        setDeploymentAuthIntent(intent)
        return { ok: false, needsAuth: true }
      }
      if (intent.action === 'preview') {
        setDeploymentPreview(undefined)
        setDeploymentPreviewAt(undefined)
      }
      await runSlice('deployment', { force: true })
      return { ok: false, error: sanitizeMessage(err instanceof Error ? err.message : '') || '操作结果未确认，请重新核验路由器状态。' }
    } finally {
      deployLocked.current = false
      if (mounted.current) {
        setDeploymentPending(undefined)
        setDeploymentDirection(undefined)
      }
    }
  }, [abortSlice, runSlice, setDeploymentData])

  const clearDeploymentAuthIntent = useCallback(() => {
    setDeploymentAuthIntent(undefined)
  }, [])

  const refreshAllVisible = useCallback(async () => {
    const tasks: Promise<void>[] = [runSlice('overview'), runSlice('deployment')]
    const p = activePageRef.current
    const devStale = !devicesUpdatedRef.current || Date.now() - devicesUpdatedRef.current > MAX_DEVICES_STALE_MS
    if (p === 'devices' || p === 'overview' || devStale) tasks.push(runSlice('devices'))
    if (p === 'traffic' || p === 'overview') tasks.push(runSlice('trafficLive'), runSlice('traffic24h'))
    if (p === 'deployment') tasks.push(runSlice('settings'), runSlice('providers'), runSlice('logs'))
    if (p === 'providers') tasks.push(runSlice('providers'), runSlice('quality'), runSlice('trafficLive'))
    if (p === 'logs' || drawerRef.current) tasks.push(runSlice('logs'))
    if (p === 'settings') tasks.push(runSlice('settings'))
    await Promise.all(tasks)
  }, [runSlice])

  const refreshAfterRename = useCallback(async () => {
    await Promise.all([
      runSlice('devices', { force: true }),
      runSlice('overview', { force: true }),
      runSlice('traffic24h', { force: true }),
      runSlice('trafficLive', { force: true }),
    ])
  }, [runSlice])

  const refreshAfterPolicyChange = useCallback(async () => {
    await Promise.all([
      runSlice('devices', { force: true }),
      runSlice('overview', { force: true }),
    ])
  }, [runSlice])

  // Initial hydration (paused while tab is hidden)
  useEffect(() => {
    if (typeof document !== 'undefined' && document.hidden) return
    void Promise.all([
      runSlice('overview'),
      runSlice('devices'),
      runSlice('deployment'),
      runSlice('settings'),
      runSlice('traffic24h'),
    ])
  }, [runSlice])

  // Page switch fetches (paused while hidden; never tears down throughput buffer)
  useEffect(() => {
    if (typeof document !== 'undefined' && document.hidden) return
    if (activePage === 'overview') {
      void runSlice('overview')
      void runSlice('trafficLive')
      void runSlice('traffic24h')
      void runSlice('deployment')
      void runSlice('devices')
    } else if (activePage === 'deployment') {
      void runSlice('deployment')
      void runSlice('settings')
      void runSlice('providers')
      void runSlice('logs')
    } else if (activePage === 'devices') {
      void runSlice('devices')
    } else if (activePage === 'traffic') {
      void runSlice('trafficLive')
      void runSlice('traffic24h')
    } else if (activePage === 'providers') {
      void runSlice('providers')
      void runSlice('quality')
      void runSlice('trafficLive')
    } else if (activePage === 'logs') {
      void runSlice('logs')
      void runSlice('overview')
      void runSlice('providers')
    } else if (activePage === 'settings') {
      void runSlice('settings')
      void runSlice('deployment')
    }
  }, [activePage, runSlice])

  useEffect(() => {
    if (drawerDeviceId && (typeof document === 'undefined' || !document.hidden)) {
      void runSlice('logs')
      void runSlice('traffic24h')
    }
  }, [drawerDeviceId, runSlice])

  // Visibility pause & resume
  useEffect(() => {
    const onVisibility = () => {
      const hidden = document.hidden
      setIsDocumentHidden(hidden)
      if (!hidden) void refreshAllVisible()
    }
    document.addEventListener('visibilitychange', onVisibility)
    return () => document.removeEventListener('visibilitychange', onVisibility)
  }, [refreshAllVisible])

  // Single-source page-aware polling timers
  useEffect(() => {
    const timers: number[] = []
    const schedule = (key: SliceKey, ms: number) => {
      timers.push(window.setInterval(() => {
        if (!document.hidden) void runSlice(key)
      }, ms))
    }

    schedule('overview', 4000)

    if (activePage === 'overview') {
      schedule('trafficLive', 4000)
      schedule('traffic24h', 12000)
      schedule('deployment', 8000)
      schedule('devices', 8000)
    } else if (activePage === 'deployment') {
      const depState = deployment.data?.deployment_state || deployment.data?.machine_state || deployment.data?.phase
      const fastDeploy = depState === 'deploying' || depState === 'draining' || depState === 'busy' || !!deploymentPending
      schedule('deployment', fastDeploy ? 2000 : 8000)
      schedule('settings', 10000)
      schedule('providers', 15000)
      schedule('devices', 15000)
    } else if (activePage === 'devices') {
      schedule('devices', 6000)
      schedule('deployment', 10000)
    } else if (activePage === 'traffic') {
      schedule('trafficLive', 4000)
      schedule('traffic24h', 10000)
      schedule('devices', 30000)
    } else if (activePage === 'providers') {
      schedule('providers', 8000)
      schedule('quality', 15000)
      schedule('trafficLive', 6000)
      schedule('devices', 30000)
    } else if (activePage === 'logs') {
      schedule('logs', 6000)
      schedule('providers', 15000)
      schedule('devices', 30000)
    } else if (activePage === 'settings') {
      const depState = deployment.data?.deployment_state || deployment.data?.machine_state || deployment.data?.phase
      const fastDeploy = depState === 'deploying' || depState === 'draining' || depState === 'busy' || !!deploymentPending
      schedule('deployment', fastDeploy ? 2000 : 8000)
      schedule('settings', 8000)
      schedule('devices', 30000)
    }

    if (drawerDeviceId && activePage !== 'logs') {
      schedule('logs', 6000)
    }

    return () => {
      timers.forEach(id => window.clearInterval(id))
    }
  }, [activePage, drawerDeviceId, deployment.data?.deployment_state, deployment.data?.machine_state, deployment.data?.phase, deploymentPending, runSlice])

  const openDeviceDrawer = useCallback((id: string) => setDrawerDeviceId(id), [])
  const closeDeviceDrawer = useCallback(() => setDrawerDeviceId(undefined), [])

  // Independently memoized derived device slices & O(1) lookup maps
  const deviceList = useMemo(
    () => devices.data?.devices ?? overview.data?.clients ?? [],
    [devices.data?.devices, overview.data?.clients],
  )
  const { deviceById, deviceByMac } = useMemo(() => {
    const byId = new Map<string, WebDevice>()
    const byMac = new Map<string, WebDevice>()
    for (const d of deviceList) {
      if (d.id) byId.set(d.id, d)
      if (d.mac) byMac.set(d.mac.toLowerCase(), d)
    }
    return { deviceById: byId, deviceByMac: byMac }
  }, [deviceList])

  const deviceCounts = useMemo(() => {
    const authoritativeCounts = devices.data?.devices ? devices.data.counts : overview.data?.devices
    return deriveDeviceCounts(deviceList, authoritativeCounts)
  }, [deviceList, devices.data?.devices, devices.data?.counts, overview.data?.devices])

  const deploymentStatus = useMemo(
    () => deriveDeploymentStatus(deployment.data, overview.data, deviceCounts, deviceList, {
      pendingDirection: deploymentDirection,
      error: deployment.error && !deployment.data,
    }),
    [deployment.data, overview.data, deviceCounts, deviceList, deploymentDirection, deployment.error],
  )

  const routerInfo = useMemo(
    () => mergeRouterInfo(deployment.data, settings.data, overview.data),
    [deployment.data, settings.data, overview.data],
  )

  const ipv6Report = useMemo(
    () => resolveUnifiedIPv6Report(overview.data, deployment.data, providers.data, quality.data, settings.data),
    [overview.data, deployment.data, providers.data, quality.data, settings.data],
  )

  const version = settings.data?.version || overview.data?.version || initialVersion || ''

  const value = useMemo<FlowWatchStoreValue>(() => ({
    overview,
    devices,
    deployment,
    providers,
    quality,
    trafficLive,
    traffic24h,
    logs,
    settings,
    throughputHistory,
    isDocumentHidden,
    deviceList,
    deviceById,
    deviceByMac,
    deviceCounts,
    deploymentStatus,
    routerInfo,
    ipv6Report,
    version,
    deploymentPending,
    deploymentDirection,
    deploymentPreview,
    deploymentPreviewAt: deploymentPreviewAt && Date.now() - deploymentPreviewAt < PREVIEW_TTL_MS ? deploymentPreviewAt : undefined,
    deploymentAuthIntent,
    runDeploymentAction,
    clearDeploymentAuthIntent,
    refreshSlice: runSlice,
    refreshAllVisible,
    refreshAfterRename,
    refreshAfterPolicyChange,
    setDeploymentData,
    drawerDeviceId,
    openDeviceDrawer,
    closeDeviceDrawer,
  }), [
    overview, devices, deployment, providers, quality, trafficLive, traffic24h, logs, settings,
    throughputHistory, isDocumentHidden, deviceList, deviceById, deviceByMac, deviceCounts,
    deploymentStatus, routerInfo, ipv6Report, version, deploymentPending, deploymentDirection,
    deploymentPreview, deploymentPreviewAt, deploymentAuthIntent, runDeploymentAction, clearDeploymentAuthIntent,
    runSlice, refreshAllVisible, refreshAfterRename, refreshAfterPolicyChange, setDeploymentData,
    drawerDeviceId, openDeviceDrawer, closeDeviceDrawer,
  ])

  return <FlowWatchContext.Provider value={value}>{children}</FlowWatchContext.Provider>
}

export function useFlowWatch(): FlowWatchStoreValue {
  const ctx = useContext(FlowWatchContext)
  if (!ctx) throw new Error('useFlowWatch must be used inside FlowWatchProvider')
  return ctx
}
