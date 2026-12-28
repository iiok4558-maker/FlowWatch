export type GatewayStatus = {
  gateway: string
  interface: string
  lan_ip: string
  dhcp: string
  dhcp_enabled: boolean
  mihomo: string
  tun?: string
  tun_interface?: string
  tun_error?: string
  pf_anchor: string
  forwarding: string
  client_count: number
}

export type DoctorCheck = { name: string; ok: boolean; message?: string }
export type Lease = { ip: string; mac: string; hostname?: string; registered_name?: string; expires_at: string; online: boolean }
export type ProxyGroup = { name: string; type: string; selected: string; options: string[] }
export type LocalRoutingMode = 'rule' | 'global' | 'direct'
export type LocalRouting = {
  schema_version: number
  mode: LocalRoutingMode
  available_modes: LocalRoutingMode[]
  global_group?: ProxyGroup
  udp_behavior: 'rules' | 'proxy' | 'direct' | 'reject'
  transports: Array<'tun' | 'loopback_explicit_proxy'>
  new_connections_only: boolean
  consistent: boolean
  warning?: string
}
export type ProxyHealthEntry = {
  name: string
  type: string
  selected?: string
  provider?: string
  udp: boolean
  status: 'untested' | 'reachable' | 'unreachable' | 'timeout' | 'error' | 'not_applicable'
  delay_ms?: number
  tested_at?: string
  probeable: boolean
  error?: string
}
export type ProxyHealthSnapshot = { schema_version: number; test_url: string; proxies: ProxyHealthEntry[] }
export type ProxyHealthTestResponse = {
  schema_version: number
  test_url: string
  results: Array<{ name: string; status: ProxyHealthEntry['status']; delay_ms?: number; tested_at: string; test_url: string; error?: string }>
}
export type ProviderProxy = { name: string; type: string; alive: boolean }
export type ProxyProvider = { name: string; type: string; vehicle_type: string; updated_at?: string; proxy_count: number; proxies: ProviderProxy[] }
export type RuleProvider = { name: string; type: string; vehicle_type: string; behavior?: string; updated_at?: string; rule_count: number }
export type NetworkSnapshot = { network_service: string; interface: string; hardware_address?: string; ipv4?: string; subnet_mask?: string; router?: string; dns: string[]; ipv6_default: boolean }
export type NetworkInterfaceOption = { interface: string; network_service: string }
export type NetworkInterfacesResponse = { schema_version: number; interfaces: NetworkInterfaceOption[] }
export type Recovery = { stage: string; topology?: string; required: boolean; updated_at?: string; recovery_notes?: string; network_snapshot?: NetworkSnapshot; client_validation_skipped?: boolean }
export type GatewayPlan = { schema_version: number; revision: string; topology: string; snapshot: NetworkSnapshot; protected_ipv4: string[]; dhcp_servers: string[]; warnings: string[]; blockers: string[] }
export type Operation = { id: string; kind: string; state: string; error?: string }
export type ControlConfig = {
  schema_version: number; revision: string
  gateway: { mode: 'same_lan' | 'same_wifi_dhcp' | 'isolated_lan'; interface: string; lan_ip: string; upstream_interface: string }
  dhcp: { enabled: boolean; range_start: string; range_end: string; lease_time: string; domain: string }
  dns: { listen: string; upstream: string }
  transparent: { mode: 'off' | 'tun'; strict_route: boolean }
  local_system_proxy: { enabled: boolean }
  device_policy: { enabled: boolean; protected_ipv4: string[] }
}

export type Overview = {
  schema_version: number
  revision: string
  topology: string
  desired_digest?: string
  applied_digest?: string
  desired_profile_digest?: string
  applied_profile_digest?: string
  drift: boolean
  warnings: string[]
  status: GatewayStatus
  status_error?: string
  doctor: DoctorCheck[]
  doctor_healthy: boolean
  leases: Lease[]
  policies: ProxyGroup[]
  providers: { proxy_providers: ProxyProvider[]; rule_providers: RuleProvider[] }
  recovery: Recovery
}

export type Source = {
  id: string
  name: string
  kind: string
  origin: string
  digest: string
  size: number
  valid: boolean
  validation?: string
  desired: boolean
  applied: boolean
  versions: Array<{ digest: string; size: number; valid: boolean; validation?: string; imported_at: string; desired: boolean; applied: boolean }>
  diff: { previous_digest?: string; proxies_added: string[]; proxies_removed: string[]; groups_added: string[]; groups_removed: string[]; proxy_providers_added: string[]; proxy_providers_removed: string[]; rule_providers_added: string[]; rule_providers_removed: string[]; rule_count_delta: number }
  imported_at: string
  inventory: {
    proxies: string[]
    proxy_providers: string[]
    proxy_groups: string[]
    rule_providers: string[]
    rule_count: number
    terminal_match: boolean
    warnings: string[]
  }
}

export type DeviceEgressMode = 'inherit_global' | 'dedicated'
export type AppliedDeviceEgressMode = DeviceEgressMode | 'legacy_fallback'
export type CompiledDevice = { id: string; mac: string; ipv4: string; profile: string; egress_mode?: AppliedDeviceEgressMode | ''; groups: Record<string, string> }
export type ObservedDevice = { ip: string; mac?: string; active_connections: number; neighbor_observed: boolean }
export type DevicesResponse = {
  desired_digest?: string
  applied_digest?: string
  drift: boolean
  applied: boolean
  devices: CompiledDevice[]
  desired_devices?: CompiledDevice[]
  applied_devices?: CompiledDevice[]
  changed_devices?: string[]
  leases: Lease[]
  observed_devices: ObservedDevice[]
  observation_error?: string
}

export type DeviceTrafficRow = {
  name?: string
  hostname?: string
  ip: string
  mac: string
  online: boolean
  active_connections: number
  upload: number
  download: number
  upload_rate: number
  download_rate: number
  primary_egress?: string
  identity_source?: 'dhcp_lease' | 'registered_static' | 'observed_traffic' | 'gateway_local'
  transport?: 'none' | 'tun' | 'explicit_proxy' | 'tun_and_explicit_proxy' | 'other'
}

export type TrafficRates = { upload: number; download: number }

export type DeviceTraffic = {
  schema_version: number
  revision: string
  sampled_at: string
  scope: 'active_sessions'
  gateway_local: DeviceTrafficRow
  devices: DeviceTrafficRow[]
  totals: { devices: number; active_connections: number; upload: number; download: number; upload_rate: number; download_rate: number }
  gateway_rates: TrafficRates
  unidentified_device_connections: number
  unclassified_connections: number
  /** Legacy count of gateway-local plus unclassified connections. */
  unmatched_connections: number
  connection_error?: string
}

export type TrafficHistoryPoint = {
  sampled_at: string
  upload: number
  download: number
  devices: Record<string, TrafficRates>
}

export type PolicyRule = {
  id: string
  match: { domains?: string[]; ip_cidrs?: string[]; protocols?: string[]; ports?: string[]; rule_sets?: string[] }
  action?: string
  policies?: string[]
  on_unsupported?: string
}
export type PolicyProfile = { id: string; template?: string; default_policies: string[]; on_unsupported?: string; rules?: PolicyRule[] }
export type PolicyDevice = { id: string; name?: string; mac: string; ipv4: string; profile: string; egress_mode?: DeviceEgressMode }
export type PolicyTemplate = { id: string; default_policies: string[]; on_unsupported?: string; rules?: PolicyRule[] }
export type PolicyRuleSet = { id: string; type?: 'inline' | 'http'; behavior: 'domain' | 'ipcidr' | 'classical'; format?: string; url?: string; interval?: number; payload?: string[] }
export type PolicySet = { devices: PolicyDevice[]; profiles: PolicyProfile[]; templates: PolicyTemplate[]; rule_sets: PolicyRuleSet[] }
export type DevicePolicyDocument = { schema_version: number; revision: string; policy: PolicySet }

export type APIError = { message?: string; error?: { code?: string; message?: string } }
export type Diagnostics = { schema_version: number; revision: string; connections: { upload_total: number; download_total: number; connections: Array<{ id: string; upload: number; download: number; rule?: string; chains?: string[]; metadata?: Record<string, unknown> }> }; connection_error?: string; logs: Record<string, string[]>; operations: Array<{ id: string; kind: string; state: string; error?: string; created_at: string; updated_at: string }>; recovery: Recovery }

export type ConnectivityTarget = {
  id: string
  name: string
  category: 'china' | 'global' | 'ai' | 'developer'
  symbol: string
  url: string
  expected_route: 'direct' | 'proxy' | 'reject' | 'any'
}
export type ConnectivitySample = { status: string; delay_ms?: number; http_status?: number; error?: string }
export type ConnectivityResult = {
  target_id: string
  status: string
  grade: 'excellent' | 'good' | 'slow' | 'very_slow' | 'timeout'
  median_ms?: number
  http_status?: number
  chain: string[]
  rule?: string
  rule_payload?: string
  route: 'direct' | 'proxy' | 'reject' | 'unknown'
  route_match?: boolean
  samples: ConnectivitySample[]
  tested_at: string
}
export type ConnectivityResponse = {
  schema_version: number
  source: 'gateway_mihomo'
  scope: 'local_mac_runtime'
  rounds: number
  targets: ConnectivityTarget[]
  results: ConnectivityResult[]
  started_at?: string
  completed_at?: string
}

export type WebSession = { authenticated: boolean; needs_setup?: boolean; setup_authorized?: boolean; csrf_token?: string }
export type GatewayAction = 'start' | 'stop' | 'reload'
export type EnrollmentMode = 'manual_default_gateway' | 'l2_transparent'
export type EnrollmentState = 'failed' | 'not_enrolled' | 'pending' | 'enrolled' | 'enrolled_smart_split' | 'enrolled_direct_only' | 'unknown'
export type TrafficWindow = 'live' | '24h'
export type TrafficAmounts = { download?: number; upload?: number; total?: number }
export type TrafficTotals = TrafficAmounts & Partial<Record<'direct' | 'vpn' | 'unknown', TrafficAmounts>>
export type TrafficSubject = TrafficAmounts & {
  device_type?: string; mac?: string
  id?: string; device_id?: string; name?: string; app_name?: string; display_name?: string
  host?: string; ip?: string; upload_rate?: number; download_rate?: number
  upload_24h?: number; download_24h?: number
}
export type LedgerSnapshot = {
  today?: number; unavailable?: boolean
  measurement_state?: 'active' | 'stopped' | 'stale' | 'unavailable' | 'zero_measured'
  historical?: boolean; last_valid_sample_at?: string; data_source?: string; coverage_scope?: string
  unattributed_bytes?: number; missing_note?: string
  gateway_state?: string; sampled_at?: string; totals?: TrafficTotals
  devices?: TrafficSubject[]; host_apps?: TrafficSubject[]; coverage_note?: string
  fallback?: boolean
}
export type IPv6StatusReport = {
  code: 'unmanaged' | 'direct' | 'vpn_verified' | 'vpn_unsupported' | 'probe_failed' | 'bypass_risk'
  label: string
  vpn_code?: string
  vpn_label?: string
  lan_ra_status?: string
  bypass_risk?: boolean
  summary?: string
  egress_ip?: string
  egress_asn?: string
  egress_org?: string
  egress_loc?: string
  direct_ip?: string
  matches_local_isp?: boolean
  router_ipv6_status?: string
  checked_at?: string
}
export type VPNProvider = {
  exit_ip?: string; region?: string; exit_region?: string; last_checked_at?: string
  id: string; name?: string; service_key?: string; protocol_label?: string; kind?: string; state?: string
  capabilities?: string[] | (Partial<Record<'tcp' | 'udp' | 'ipv4' | 'ipv6', boolean>> & {
    udp_state?: string; udp_detail?: string; udp_relay_addr?: string; udp_mapped_ip?: string; udp_rtt_ms?: number
    ipv6_state?: string; ipv6_detail?: string; ipv6_egress_ip?: string; ipv6_egress_asn?: string; ipv6_egress_loc?: string; ipv6_local_isp_leak?: boolean
  })
  endpoint?: string | { host?: string; port?: number; interface?: string }; interface?: string; policy_mode?: string
  tun?: TunStatus; active_connection?: boolean; available?: boolean; detail?: string; verified_at?: string
}
export type ProviderServiceGroup = {
  service_key: string; name: string; available?: boolean; active_connection?: boolean; protocols: VPNProvider[]
}
export type ProvidersResponse = {
  providers?: VPNProvider[]; services?: ProviderServiceGroup[]
  active_provider_id?: string; configured_provider_id?: string; effective_provider_id?: string
  effective_provider?: VPNProvider; gateway_state?: string; last_health_check_at?: string
  tun?: TunStatus; policy_mode?: string; ipv6_limitation?: string
  ipv6_status?: string; ipv6_policy?: string; ipv6_status_report?: IPv6StatusReport
  udp_status?: string; udp_detail?: string
}
export type TunStatus = { interface?: string; verified?: boolean; active?: boolean; verification_status?: string }
export type DNSStatus = { state?: string; upstream?: string; hijack?: boolean }
export type RouterAuthStatus = {
  authenticated: boolean
  router_ip?: string
  router_model?: string
  router_firmware?: string
  keychain_saved?: boolean
  auth_mode?: 'none' | 'session' | 'keychain'
}
export type RouterSettings = {
  router_ip?: string
  router_model?: string
  router_auth_mode?: RouterAuthStatus['auth_mode']
  keychain_saved?: boolean
  default_policy?: string
}
export type WebSettings = RouterSettings & {
  deployment_state?: string; deployment_state_label?: string; gateway_state_label?: string
  short_commit?: string; allowed_actions?: Record<string, boolean>; disabled_reasons?: Record<string, string>
  diagnostics_export_url?: string
  gateway?: { ipv6_mode?: string; lan_ipv6?: string|string[]; state?: string; lan_ip?: string; interface?: string }
  dns?: DNSStatus; tun?: TunStatus; background_services?: { helper?: string; control?: string }
  version?: string; commit?: string
  ipv6_policy?: string; ipv6_status_report?: IPv6StatusReport
}
export type Quality = {
  state?: 'stopped' | 'probing' | 'ok' | 'failed' | 'stale'
  last_success_at?: string; last_error?: string; system_vpn_detected?: boolean; direct_evidence_note?: string
  router_status?: string; domestic_status?: string; vpn_status?: string; direct_ipv4_status?: string
  direct_ipv6_probe?: { stage: string; error?: string }; vpn_ipv6_probe?: { stage: string; error?: string }
  direct_ipv6?: string; vpn_ipv6?: string; ipv6_policy?: string; ipv6_status?: string; ipv6_status_report?: IPv6StatusReport; checked?: string
  domestic_ms?: number; vpn_ms?: number; router_ms?: number; direct_ip?: string; vpn_ip?: string; ipv6?: string[]
}
export type DeviceCounts = {
  manual_direct?: number; awaiting_network?: number; failed?: number
  enrolled?: number; smart_split?: number; discovered?: number; pending?: number
  total_records?: number; current_clients?: number; online_confirmed?: number
  manageable?: number; history_offline?: number; identity_pending?: number; protected_count?: number
}
export type LogEntry = {
  timestamp?: string; source: string; stream?: string; level: 'info' | 'warn' | 'error'
  operation_id?: string; device_name?: string; result?: string; message: string
}
export type WebOverview = WebSettings & {
  vpn_state?: string; vpn_state_label?: string; warning_count?: number; error_count?: number; diagnostic_notice_count?: number
  recent_issues?: LogEntry[]; flowwatch_rss_bytes?: number; traffic_state?: string; traffic_note?: string
  ipv6_mode?: string; lan_ipv6?: string|string[]; upstream_ipv4?: string; upstream_ipv6?: string; ipv6_policy?: string
  ipv6_status?: string; ipv6_status_report?: IPv6StatusReport
  connections?: number; clients?: WebDevice[]; router?: string; started_at?: string; policy_mode?: string; today?: number
  mihomo_rss?:number; host?: { control_rss?:number; disk_free?:number; cpu_percent?: number; memory_used_bytes?: number; memory_total_bytes?: number }
  active_provider?: VPNProvider; devices?: DeviceCounts
  live?: TrafficAmounts; traffic_24h?: TrafficTotals; warnings?: string[]; healthy?: boolean
}
export type ProxyResult = {
  ok: boolean; id: string; enabled: boolean; result_state?: 'effective' | 'pending'; enrollment_state?: EnrollmentState
}
export type BatchProxyResult = {
  ok: boolean; enabled: boolean; target_count: number; effective: number; pending: number; failed: number
  aborted?: boolean; not_executed?: number
  results?: Array<{ ok?: boolean; id: string; name?: string; enabled?: boolean; result_state?: 'effective' | 'pending' | 'failed' | 'not_executed'; enrollment_state?: EnrollmentState; status?: 'effective' | 'pending' | 'failed' | 'not_executed'; error?: string; reason?: string }>
}
export type WebDevice = {
  ipv6_status?: string; result_state?: string
  identity_group?: 'current' | 'history' | 'identity_pending' | 'protected'; same_name_count?: number
  policy_source?: 'PROTECTED' | 'MANUAL_DIRECT' | 'MANUAL_SMART_SPLIT' | 'DEFAULT_SMART_SPLIT'
  policy_preference?: 'smart_split' | 'direct' | 'none'
  effective_state?: 'offline' | 'smart_split' | 'direct' | 'pending_dhcp' | 'pending_traffic' | 'pending_apply' | 'unmanaged' | 'failed' | 'unknown'
  role?: 'gateway_host' | 'main_router' | 'mesh_node' | 'infrastructure' | 'identity_conflict' | 'client'
  interfaces?: Array<{ interface: string; label?: string; ipv4?: string; ipv6?: string[]; mac?: string }>
  device_type?: string; vendor?: string; name_source?: string
  hourly?: (number|null)[]; ipv6?: string[]; presence?: string; protected?: boolean; live?: TrafficAmounts; last_seen?: string
  parts?: {egress_type:string;download_bytes:number;upload_bytes:number}[]
  id?: string; name?: string; alias?: string; ip?: string; mac?: string
  pending_reason?: 'offline' | 'identity_conflict' | 'awaiting_dhcp_lease' | 'awaiting_first_gateway_traffic'
  enrollment_state?: EnrollmentState; enrollment_method?: EnrollmentMode
  proxy_enabled?: boolean; traffic?: TrafficAmounts
}
export type WebDevices = {
  default_policy?: 'DEFAULT_SMART_SPLIT'
  counts?: DeviceCounts; deployment_state?: string; gateway_state?: string
  policy_mutable?: boolean; policy_blocked_reason?: string
  unified?: boolean; deployment_mode?: string; verification_state?: string; router_ip?: string; devices?: WebDevice[]; gateway_lan_ip?: string; recommended_dns?: string
}
export type WebConnection = {
  device_id?: string; device_name?: string; device_type?: string
  route?: string; address?: string; start?: string; protocol?: string
  id?: string; source_ip?: string; destination?: string; rule?: string
  chains?: string[]; provider?: string; upload?: number; download?: number
}
export type WebLogs = {
  gateway?: string[]; mihomo?: string[]; helper?: string[]; helper_err?: string[]; control?: string[]; control_err?: string[]
  entries?: LogEntry[]; file_errors?: string[]; warning_count?: number; error_count?: number; diagnostic_notice_count?: number
  active_connections_state?: 'ok' | 'gateway_stopped' | 'unavailable'; active_connections_reason?: string
  connections?: WebConnection[]; operations?: Operation[]; errors?: string[]
}
