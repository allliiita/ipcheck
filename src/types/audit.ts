export type RiskLevel = "low" | "medium" | "high" | "critical";
export type PriorityLevel = "P0" | "P1" | "P2";

export interface ExpectedExitConfig {
  expectedIpv4: string;
  expectedIpv6: string;
  expectedCountry: string;
}

export interface ProxyHeaderFinding {
  name: string;
  value: string;
  severity: RiskLevel;
  reason: string;
}

export interface VercelEdgeGeo {
  country: string | null;
  countryRegion: string | null;
  city: string | null;
  timezone: string | null;
  asNumber: string | null;
  latitude: string | null;
  longitude: string | null;
}

export interface ServerInspectResult {
  clientIp: string;
  ipVersion: "IPv4" | "IPv6" | "unknown";
  forwardedChain: string[];
  proxyHeaderFindings: ProxyHeaderFinding[];
  allHeaders: Record<string, string>;
  vercelGeo: VercelEdgeGeo;
  acceptLanguage: string | null;
  userAgent: string | null;
  timestamp: string;
}

export interface IpGeoInfo {
  ip: string;
  valid: boolean;
  isPrivate?: boolean;
  country: string | null;
  countryCode: string | null;
  region: string | null;
  city: string | null;
  timezone: string | null;
  isp: string | null;
  org: string | null;
  asn: string | null;
  asnNumber: number | null;
  isHosting: boolean;
  isProxy: boolean;
  isMobile: boolean;
  isAws: boolean;
  cloudProvider: string | null;
  anthropicRegionStatus: "supported" | "restricted" | "unknown";
  source: string;
}

export interface PublicIpResult {
  ipv4: string | null;
  ipv6: string | null;
  serverSeenIp: string | null;
  ipv4Geo: IpGeoInfo | null;
  ipv6Geo: IpGeoInfo | null;
  matchesExpectedIpv4: boolean | null;
  matchesExpectedIpv6: boolean | null;
  ipv6LeakSuspected: boolean;
  ipv4Error?: string;
  ipv6Error?: string;
}

export interface DnsResolverEntry {
  ip: string;
  geo: string;
  countryCode: string | null;
  org: string | null;
  source: string;
}

export interface DnsLeakResult {
  status: "ok" | "warning" | "leak" | "unavailable";
  resolvers: DnsResolverEntry[];
  ednsClientSubnet: {
    ip: string;
    geo: string;
  } | null;
  dohReachable: boolean | null;
  cloudflareTraceIp: string | null;
  cloudflareTraceLoc: string | null;
  countryMismatch: boolean;
  fakeIpSuspected: boolean;
  summary: string;
}

export interface WebRtcCandidateInfo {
  type: "host" | "srflx" | "prflx" | "relay" | "unknown";
  protocol: string;
  address: string;
  port: number | null;
  isMdns: boolean;
  isPrivate: boolean;
  isIpv6: boolean;
}

export interface WebRtcResult {
  supported: boolean;
  publicIpv4s: string[];
  publicIpv6s: string[];
  localIps: string[];
  mdnsHostnames: string[];
  candidates: WebRtcCandidateInfo[];
  leakDetected: boolean;
  leakedIps: string[];
  mdnsExposed: boolean;
  durationMs: number;
  error?: string;
}

export interface BrowserFingerprintResult {
  language: string;
  languages: string[];
  acceptLanguage: string | null;
  timezone: string;
  timezoneOffsetMinutes: number;
  screenResolution: string;
  viewportResolution: string;
  devicePixelRatio: number;
  colorDepth: number;
  platform: string;
  hardwareConcurrency: number | null;
  deviceMemory: number | null;
  maxTouchPoints: number;
  webdriver: boolean;
  webglVendor: string | null;
  webglRenderer: string | null;
  connectionType: string | null;
  connectionEffectiveType: string | null;
  timezoneMatchesExitIp: boolean | null;
  languageMatchesExitIp: boolean | null;
  anomalies: string[];
}

export interface LocalNetworkSelfCheck {
  hasTunInterface: boolean;
  hasFakeIpDns: boolean;
  hasFullRouteTakeover: boolean;
  isAndroidClient: boolean;
  hasMdnsNeighbors: boolean;
}

export interface RiskFactor {
  id: string;
  category:
    | "ip_location"
    | "dns"
    | "webrtc"
    | "http_headers"
    | "fingerprint"
    | "local_proxy"
    | "mdns";
  severity: RiskLevel;
  points: number;
  title: string;
  description: string;
}

export interface RemediationItem {
  id: string;
  priority: PriorityLevel;
  category: string;
  title: string;
  action: string;
  command?: string;
}

export interface AuditReport {
  id: string;
  timestamp: string;
  durationMs: number;
  expectedConfig: ExpectedExitConfig;
  serverInspect: ServerInspectResult | null;
  publicIp: PublicIpResult;
  dnsLeak: DnsLeakResult;
  webrtc: WebRtcResult;
  fingerprint: BrowserFingerprintResult;
  selfCheck: LocalNetworkSelfCheck;
  score: number;
  grade: RiskLevel;
  riskFactors: RiskFactor[];
  remediations: RemediationItem[];
}
