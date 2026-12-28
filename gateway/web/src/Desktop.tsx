import { useCallback, useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import { authenticationRequiredEvent, RequestError, webApi } from './api'
import { useAction } from './DesktopUI'
import { FlowWatchProvider, useFlowWatch } from './state/FlowWatchContext'
import type { NavPageId } from './state/model'
import { DeviceDetailDrawer } from './v3/components/DeviceDetailDrawer'
import { Icon, type IconName } from './v3/icons'
import { DeploymentPage } from './v3/pages/DeploymentPage'
import { DevicesPage } from './v3/pages/DevicesPage'
import { OverviewPage } from './v3/pages/OverviewPage'
import { ProvidersPage } from './v3/pages/ProvidersPage'
import { RuntimeCenterPage } from './v3/pages/RuntimeCenterPage'
import { SettingsPage } from './v3/pages/SettingsPage'
import { TrafficPage } from './v3/pages/TrafficPage'

const NAV_ITEMS: ReadonlyArray<{ path: NavPageId; label: string; sub: string; icon: IconName }> = [
  { path: 'overview', label: '首页', sub: '网络总览', icon: 'overview' },
  { path: 'deployment', label: '部署管理', sub: '网关接管', icon: 'router' },
  { path: 'devices', label: '设备', sub: '终端管理', icon: 'devices' },
  { path: 'traffic', label: '流量', sub: '流量分析', icon: 'traffic' },
  { path: 'providers', label: 'VPN 出口', sub: '服务管理', icon: 'vpn' },
  { path: 'logs', label: '运行中心', sub: '运行监测', icon: 'runtime' },
  { path: 'settings', label: '设置', sub: '系统配置', icon: 'settings' },
]

function resolvePage(): NavPageId {
  const seg = window.location.pathname.split('/')[1]
  if (seg === 'diagnostics') return 'logs'
  if (seg === 'network') return 'settings'
  if (seg === 'settings' && new URLSearchParams(window.location.search).get('section') === 'gateway') return 'deployment'
  return NAV_ITEMS.find(item => item.path === seg)?.path ?? 'overview'
}

function Brand({ compact = false }: { compact?: boolean }) {
  return (
    <div className="fw-brand">
      <div className="fw-brand-mark" aria-hidden="true">
        <svg viewBox="0 0 28 28" fill="none">
          <path d="M4 17h4.5l3.2-9 3.6 11.5 2.7-6.5H24" stroke="#fff" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </div>
      <div>
        <strong>FlowWatch</strong>
        {!compact && <span>家庭网络智能平台</span>}
      </div>
    </div>
  )
}

function ShellInner({
  page,
  navigate,
  dark,
  setDark,
  onLogout,
}: {
  page: NavPageId
  navigate: (next: NavPageId) => void
  dark: boolean
  setDark: (dark: boolean) => void
  onLogout: () => void
}) {
  const store = useFlowWatch()
  const [navOpen, setNavOpen] = useState(false)
  const meta = NAV_ITEMS.find(item => item.path === page) ?? NAV_ITEMS[0]

  const content = {
    overview: <OverviewPage onNavigate={navigate} />,
    deployment: <DeploymentPage />,
    devices: <DevicesPage />,
    traffic: <TrafficPage />,
    providers: <ProvidersPage />,
    logs: <RuntimeCenterPage />,
    settings: <SettingsPage dark={dark} setDark={setDark} onLogout={onLogout} onNavigate={navigate} />,
  }

  return (
    <div className="fw-shell">
      {navOpen && <div className="fw-rail-scrim" onClick={() => setNavOpen(false)} aria-hidden="true" />}
      <aside className={`fw-rail ${navOpen ? 'open' : ''}`}>
        <Brand />
        <nav aria-label="管理页面">
          {NAV_ITEMS.map(item => (
            <a
              key={item.path}
              href={`/${item.path}`}
              className="fw-nav-item"
              aria-current={page === item.path ? 'page' : undefined}
              onClick={event => {
                if (event.button || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return
                event.preventDefault()
                navigate(item.path)
                setNavOpen(false)
              }}
            >
              <Icon name={item.icon} size={18} />
              <span className="fw-nav-text">
                <span>{item.label}</span>
                <small>{item.sub}</small>
              </span>
            </a>
          ))}
        </nav>
        <div className="fw-rail-footer">
          <span>
            {store.isDocumentHidden
              ? '后台降频'
              : store.overview.error && !store.overview.data
                ? '连接异常'
                : !store.overview.data && !store.providers.data && !store.devices.data
                  ? '正在连接'
                  : '实时监测中'}
          </span>
          <span className="fw-mono">{(() => {
            const uiVer = typeof __FLOWWATCH_VERSION__ === 'string' && __FLOWWATCH_VERSION__ !== 'dev' ? __FLOWWATCH_VERSION__ : ''
            const ver = uiVer || store.version
            return ver ? `V${ver.replace(/^v/i, '')}` : '—'
          })()}</span>
        </div>
      </aside>

      <div className="fw-workspace">
        <header className="fw-topbar">
          <div className="fw-topbar-left">
            <button type="button" className="fw-icon-btn fw-menu-btn" aria-label="打开导航菜单" onClick={() => setNavOpen(v => !v)}>
              <Icon name="menu" size={18} />
            </button>
            <div className="fw-crumb">
              <span>FlowWatch</span>
              <Icon name="chevronRight" size={14} />
              <strong>{meta.label} · {meta.sub}</strong>
            </div>
          </div>
          <div className="fw-topbar-right">
            <button
              type="button"
              className="fw-btn fw-btn-sm"
              aria-pressed={dark}
              aria-label={dark ? '切换到浅色主题' : '切换到深色主题'}
              onClick={() => setDark(!dark)}
            >
              <Icon name={dark ? 'sun' : 'moon'} size={14} />
              <span>{dark ? '浅色' : '深色'}</span>
            </button>
          </div>
        </header>

        <main className="fw-main">
          <div className="fw-page-head">
            <div>
              <h1>{meta.label} · {meta.sub}</h1>
            </div>
          </div>
          {content[page]}
        </main>
      </div>

      <DeviceDetailDrawer />
    </div>
  )
}

export function Desktop() {
  const [auth, setAuth] = useState<'checking' | 'setup' | 'setup-locked' | 'signed-out' | 'signed-in' | 'unavailable'>('checking')
  const [expired, setExpired] = useState(false)
  const [attempt, setAttempt] = useState(0)
  const [page, setPage] = useState<NavPageId>(resolvePage)
  const [dark, setDark] = useState(() => localStorage.getItem('flowwatch-theme') === 'dark')
  const initialVersion = typeof __FLOWWATCH_VERSION__ === 'string' && __FLOWWATCH_VERSION__ !== 'dev' ? __FLOWWATCH_VERSION__ : ''

  const navigate = useCallback((next: NavPageId) => {
    if (window.location.pathname !== `/${next}`) {
      history.pushState(null, '', `/${next}`)
    }
    setPage(next)
  }, [])

  useEffect(() => {
    const sync = () => setPage(resolvePage())
    const expire = () => {
      if (auth === 'signed-in') setExpired(true)
      webApi.clearSession()
      setAuth('signed-out')
    }
    window.addEventListener('popstate', sync)
    window.addEventListener(authenticationRequiredEvent, expire)
    return () => {
      window.removeEventListener('popstate', sync)
      window.removeEventListener(authenticationRequiredEvent, expire)
    }
  }, [auth])

  useEffect(() => {
    let active = true
    webApi.session().then(session => {
      if (!active) return
      if (session.authenticated) setAuth('signed-in')
      else if (session.needs_setup) setAuth(session.setup_authorized ? 'setup' : 'setup-locked')
      else setAuth('signed-out')
    }).catch(error => {
      if (active) setAuth(error instanceof RequestError && error.status === 401 ? 'signed-out' : 'unavailable')
    })
    return () => { active = false }
  }, [attempt])

  useEffect(() => {
    document.documentElement.dataset.flowwatchTheme = dark ? 'dark' : 'light'
    localStorage.setItem('flowwatch-theme', dark ? 'dark' : 'light')
  }, [dark])

  if (auth !== 'signed-in') {
    return (
      <main className="fw-login">
        <div className="fw-login-panel">
          <Brand />
          <p className="fw-sub">家庭网络控制台 · 管理员专用</p>
          {expired && <p className="fw-notice warn" role="alert">会话已失效，请重新登录。</p>}
          {auth === 'setup' ? (
            <Setup onComplete={() => { setExpired(false); setAuth('signed-in') }} />
          ) : auth === 'setup-locked' ? (
            <div className="fw-setup-locked">
              <h1>首次管理员初始化</h1>
              <p className="fw-notice info" role="status">为防止局域网其他设备抢先注册，请从这台 Mac 的「应用程序」中打开 <strong>FlowWatch</strong> 以完成首次设置。</p>
              <p className="fw-sub">打开后会自动跳转至设置页面，无需手动读取任何口令文件。</p>
              <button type="button" className="fw-btn fw-btn-primary" onClick={() => { setAuth('checking'); setAttempt(v => v + 1) }}>我已打开，重新检测</button>
            </div>
          ) : auth === 'signed-out' ? (
            <Login onLogin={() => { setExpired(false); setAuth('signed-in') }} />
          ) : (
            <>
              <h1>网关管理</h1>
              {auth === 'checking' ? (
                <p role="status">正在验证会话…</p>
              ) : (
                <>
                  <p role="alert">无法检查会话，请确认网关管理服务可用。</p>
                  <button type="button" className="fw-btn fw-btn-primary" onClick={() => { setAuth('checking'); setAttempt(v => v + 1) }}>重试</button>
                </>
              )}
            </>
          )}
        </div>
      </main>
    )
  }

  return (
    <FlowWatchProvider activePage={page} initialVersion={initialVersion}>
      <ShellInner
        page={page}
        navigate={navigate}
        dark={dark}
        setDark={setDark}
        onLogout={() => setAuth('signed-out')}
      />
    </FlowWatchProvider>
  )
}

function Setup({ onComplete }: { onComplete: () => void }) {
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [visible, setVisible] = useState(false)
  const [validationError, setValidationError] = useState('')
  const { run, pending, feedback } = useAction(() => {}, '无法完成初始化，请重试。')

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (password.length < 8) {
      setValidationError('管理员密码至少需要 8 个字符。')
      return
    }
    if (password.length > 128) {
      setValidationError('管理员密码长度不能超过 128 个字符。')
      return
    }
    if (!password.trim()) {
      setValidationError('管理员密码不能仅包含空白字符。')
      return
    }
    if (password !== confirm) {
      setValidationError('两次输入的密码不一致，请重新确认。')
      return
    }
    setValidationError('')
    await run(async () => {
      const sess = await webApi.setup(password, confirm)
      if (!sess.authenticated) throw new Error('Setup failed')
      setPassword('')
      setConfirm('')
      onComplete()
    })
  }

  return (
    <>
      <h1>设置管理员密码</h1>
      <p className="fw-sub fw-setup-hint">首次安装已完成，请设置至少 8 位的本机管理密码。密码仅以加盐哈希保存于本机。</p>
      <form onSubmit={submit} noValidate>
        <label htmlFor="fw-setup-password">管理员密码</label>
        <div className="fw-password-field">
          <input
            id="fw-setup-password"
            name="password"
            type={visible ? 'text' : 'password'}
            autoFocus
            autoComplete="new-password"
            minLength={8}
            maxLength={128}
            value={password}
            onChange={e => { setPassword(e.target.value); if (validationError) setValidationError('') }}
            placeholder="至少 8 位字符"
            required
            disabled={pending}
          />
          <button
            type="button"
            className="fw-password-toggle"
            aria-label={visible ? '隐藏密码' : '显示密码'}
            aria-pressed={visible}
            onClick={() => setVisible(v => !v)}
          >
            {visible ? '隐藏' : '显示'}
          </button>
        </div>
        <label htmlFor="fw-setup-confirm">确认密码</label>
        <input
          id="fw-setup-confirm"
          name="confirm_password"
          type={visible ? 'text' : 'password'}
          autoComplete="new-password"
          minLength={8}
          maxLength={128}
          value={confirm}
          onChange={e => { setConfirm(e.target.value); if (validationError) setValidationError('') }}
          placeholder="再次输入密码"
          required
          disabled={pending}
        />
        {validationError && <p className="fw-notice danger" role="alert">{validationError}</p>}
        {feedback}
        <button type="submit" className="fw-btn fw-btn-primary" disabled={pending}>{pending ? '正在保存…' : '保存并进入控制台'}</button>
      </form>
    </>
  )
}

function Login({ onLogin }: { onLogin: () => void }) {
  const { run, pending, feedback } = useAction(() => {}, '无法登录，请检查管理员口令后重试。')
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const form = event.currentTarget
    const passcode = String(new FormData(form).get('passcode') ?? '')
    form.reset()
    await run(async () => {
      if (!(await webApi.login(passcode)).authenticated) throw new Error('Authentication failed')
      onLogin()
    })
  }
  return (
    <>
      <h1>管理员登录</h1>
      <form onSubmit={submit}>
        <label htmlFor="fw-passcode">管理员口令</label>
        <input id="fw-passcode" name="passcode" type="password" autoFocus autoComplete="current-password" required disabled={pending} />
        {feedback}
        <button type="submit" className="fw-btn fw-btn-primary" disabled={pending}>{pending ? '正在登录…' : '登录'}</button>
      </form>
    </>
  )
}
