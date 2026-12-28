import { useEffect, useRef, useState } from 'react'
import { RequestError, webApi } from '../api'
import type { RouterSettings } from '../types'

export function RouterAuthModal({ router, cancel, resume }: {
  router?: RouterSettings
  cancel: () => void
  resume: () => void
}) {
  const dialog = useRef<HTMLDialogElement>(null)
  const input = useRef<HTMLInputElement>(null)
  const [visible, setVisible] = useState(false)
  const [save, setSave] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const [info, setInfo] = useState(router)
  useEffect(() => {
    const el = dialog.current!
    if (el.showModal) el.showModal()
    else el.open = true
    input.current?.focus()
    void webApi.routerAuth().then(setInfo).catch(() => {})
    return () => el.close?.()
  }, [])

  async function submit() {
    const field = input.current
    if (!field?.value || pending) return
    setPending(true)
    setError('')
    try {
      const status = await webApi.authorizeRouter(field.value, save)
      if (!field.isConnected) return
      if (!status.authenticated) throw new Error()
      field.value = ''
      resume()
    } catch (e) {
      field.value = ''
      setPending(false)
      setError(e instanceof RequestError && e.code === 'router_auth_failed' ? '路由器密码错误，请重试。' : '授权失败，请检查主路由连接后重试。')
      field.focus()
    }
  }

  return <dialog ref={dialog} className="fw-auth-dialog" role="dialog" aria-modal="true" aria-labelledby="router-title"
    onCancel={e => { e.preventDefault(); cancel() }}
    onKeyDown={e => { if (e.key === 'Escape') { e.preventDefault(); cancel() } }}>
    <form onSubmit={e => { e.preventDefault(); void submit() }}>
      <h2 id="router-title">授权主路由</h2>
      <div className="fw-sub" style={{ marginTop: -4 }}>{info?.router_model || router?.router_model || '主路由'} · <span className="fw-mono">{info?.router_ip || router?.router_ip || '地址未知'}</span></div>
      <label htmlFor="router-password" className="fw-auth-label">路由器密码</label>
      <div className="fw-auth-input-row">
        <input ref={input} id="router-password" required readOnly={pending} type={visible ? 'text' : 'password'} autoComplete="off" />
        <button type="button" className="fw-btn fw-btn-sm" onClick={() => setVisible(!visible)}>{visible ? '隐藏密码' : '显示密码'}</button>
      </div>
      <label className="fw-check"><input type="checkbox" checked={save} disabled={pending} onChange={e => setSave(e.target.checked)} />保存到 macOS 钥匙串（默认仅本次会话）</label>
      {error && <div className="fw-notice warn" role="alert">{error}</div>}
      <div className="fw-action-row fw-auth-foot"><button type="button" className="fw-btn fw-btn-sm" onClick={cancel}>取消</button>
        <button type="submit" className="fw-btn fw-btn-primary fw-btn-sm" disabled={pending}>{pending ? '授权中…' : '授权并继续'}</button></div>
    </form>
  </dialog>
}
