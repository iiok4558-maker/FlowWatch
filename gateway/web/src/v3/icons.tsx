import type { SVGProps } from 'react'

export type IconName =
  | 'overview'
  | 'devices'
  | 'traffic'
  | 'vpn'
  | 'runtime'
  | 'settings'
  | 'router'
  | 'shield'
  | 'shieldAlert'
  | 'checkCircle'
  | 'alertTriangle'
  | 'xCircle'
  | 'clock'
  | 'activity'
  | 'download'
  | 'upload'
  | 'refresh'
  | 'search'
  | 'edit'
  | 'copy'
  | 'sun'
  | 'moon'
  | 'menu'
  | 'x'
  | 'chevronRight'
  | 'key'
  | 'database'
  | 'cpu'
  | 'globe'
  | 'info'
  | 'logOut'
  | 'export'
  | 'phone'
  | 'tablet'
  | 'laptop'
  | 'desktop'
  | 'tv'
  | 'speaker'
  | 'box'
  | 'sliders'
  | 'server'
  | 'check'

const paths: Record<IconName, string> = {
  overview: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  devices: 'M2 5h14v9H2zM6 18h6M9 14v4M18 9h4v10h-4zM20 16h.01',
  traffic: 'M3 3v18h18M7 16v-4M12 16V8M17 16v-7',
  vpn: 'M12 3l8 3.5V12c0 4.8-3.4 8.2-8 9.5C7.4 20.2 4 16.8 4 12V6.5L12 3zM9 12l2 2 4-4',
  runtime: 'M2 12h4l3-7 4 14 3-7h6',
  settings: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09a1.65 1.65 0 0 0-1-1.51 1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09a1.65 1.65 0 0 0 1.51-1 1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33h.01a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82v.01a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z',
  router: 'M3 14h18v6H3zM7 17h.01M11 17h.01M6 14V7M18 14V7M9 4.5a4.5 4.5 0 0 1 6 0',
  shield: 'M12 3l8 3.5V12c0 4.8-3.4 8.2-8 9.5C7.4 20.2 4 16.8 4 12V6.5L12 3z',
  shieldAlert: 'M12 3l8 3.5V12c0 4.8-3.4 8.2-8 9.5C7.4 20.2 4 16.8 4 12V6.5L12 3zM12 8v4M12 16h.01',
  checkCircle: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0zM9 12l2 2 4-4',
  alertTriangle: 'M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0zM12 9v4M12 17h.01',
  xCircle: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0zM15 9l-6 6M9 9l6 6',
  clock: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0zM12 6v6l4 2',
  activity: 'M22 12h-4l-3 9L9 3l-3 9H2',
  download: 'M12 3v12M7 10l5 5 5-5M5 21h14',
  upload: 'M12 21V9M7 14l5-5 5 5M5 3h14',
  refresh: 'M21 12a9 9 0 1 1-2.64-6.36L21 8M21 3v5h-5',
  search: 'M11 19a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM21 21l-4.35-4.35',
  edit: 'M12 20h9M16.5 3.5a2.12 2.12 0 1 1 3 3L7 19l-4 1 1-4 12.5-12.5z',
  copy: 'M9 9h11v11H9zM5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1',
  sun: 'M12 17a5 5 0 1 0 0-10 5 5 0 0 0 0 10zM12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42',
  moon: 'M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z',
  menu: 'M3 6h18M3 12h18M3 18h18',
  x: 'M18 6L6 18M6 6l12 12',
  chevronRight: 'M9 18l6-6-6-6',
  key: 'M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4',
  database: 'M12 8c4.97 0 9-1.34 9-3s-4.03-3-9-3-9 1.34-9 3 4.03 3 9 3zM3 5v14c0 1.66 4.03 3 9 3s9-1.34 9-3V5M3 12c0 1.66 4.03 3 9 3s9-1.34 9-3',
  cpu: 'M6 6h12v12H6zM9 9h6v6H9zM9 1v3M15 1v3M9 20v3M15 20v3M20 9h3M20 14h3M1 9h3M1 14h3',
  globe: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z',
  info: 'M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20zM12 16v-4M12 8h.01',
  logOut: 'M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9',
  export: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3',
  phone: 'M6 2h12v20H6zM12 18h.01',
  tablet: 'M4 2h16v20H4zM12 18h.01',
  laptop: 'M4 5h16v11H4zM2 19h20',
  desktop: 'M3 4h18v12H3zM8 20h8M12 16v4',
  tv: 'M2 6h20v12H2zM7 21l2-3M17 21l-2-3',
  speaker: 'M5 2h14v20H5zM12 6h.01M12 17a3 3 0 1 0 0-6 3 3 0 0 0 0 6z',
  box: 'M4 4h16v16H4zM8 8h8v8H8z',
  sliders: 'M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M1 14h6M9 8h6M17 16h6',
  server: 'M3 3h18v7H3zM3 14h18v7H3zM7 6.5h.01M7 17.5h.01',
  check: 'M20 6L9 17l-5-5',
}

export function Icon({ name, size = 16, className, ...rest }: { name: IconName; size?: number } & Omit<SVGProps<SVGSVGElement>, 'width' | 'height'>) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={1.75}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      className={className}
      {...rest}
    >
      <path d={paths[name]} />
    </svg>
  )
}

export function deviceIconName(type = '', role = ''): IconName {
  if (role === 'main_router' || role === 'mesh_node' || /router|network|路由|网关/i.test(type)) return 'router'
  if (role === 'gateway_host') return 'server'
  if (/phone|mobile|iphone|android|手机/i.test(type)) return 'phone'
  if (/tablet|ipad|平板/i.test(type)) return 'tablet'
  if (/laptop|book|笔记本/i.test(type)) return 'laptop'
  if (/tv|television|电视/i.test(type)) return 'tv'
  if (/speaker|homepod|音箱/i.test(type)) return 'speaker'
  if (/desktop|computer|mac|pc|电脑/i.test(type)) return 'desktop'
  return 'box'
}

export function DeviceTypeIcon({ type = '', role = '', size = 16 }: { type?: string; role?: string; size?: number }) {
  return <Icon name={deviceIconName(type, role)} size={size} className="fw-dev-ico" />
}
