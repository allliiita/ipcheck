import { isFakeIpAddress, isPrivateOrReservedIp } from "@/lib/geo-rules";
import type {
  BrowserFingerprintResult,
  DnsLeakResult,
  DnsResolverEntry,
  ExpectedExitConfig,
  IpGeoInfo,
  PublicIpResult,
  ServerInspectResult,
  WebRtcCandidateInfo,
  WebRtcResult,
} from "@/types/audit";

async function fetchWithTimeout(
  url: string,
  options: RequestInit = {},
  timeoutMs = 5000
): Promise<Response | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...options,
      signal: controller.signal,
      cache: "no-store",
    });
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function runServerInspect(): Promise<ServerInspectResult | null> {
  const res = await fetchWithTimeout("/api/inspect", {}, 6000);
  if (!res || !res.ok) return null;
  try {
    return (await res.json()) as ServerInspectResult;
  } catch {
    return null;
  }
}

export async function fetchGeoInfo(ip: string): Promise<IpGeoInfo | null> {
  if (!ip || ip === "unknown") return null;
  const res = await fetchWithTimeout(
    `/api/geo?ip=${encodeURIComponent(ip)}`,
    {},
    6500
  );
  if (!res || !res.ok) return null;
  try {
    return (await res.json()) as IpGeoInfo;
  } catch {
    return null;
  }
}

async function probeSingleIp(urls: string[]): Promise<string | null> {
  for (const url of urls) {
    const res = await fetchWithTimeout(url, {}, 4000);
    if (!res || !res.ok) continue;
    try {
      const contentType = res.headers.get("content-type") ?? "";
      if (contentType.includes("application/json")) {
        const data = (await res.json()) as { ip?: string };
        if (data?.ip && typeof data.ip === "string") {
          return data.ip.trim();
        }
      } else {
        const text = (await res.text()).trim();
        if (text && /^[0-9a-fA-F:.]{3,45}$/.test(text)) {
          return text;
        }
      }
    } catch {
      continue;
    }
  }
  return null;
}

export async function runPublicIpProbe(
  serverInspect: ServerInspectResult | null,
  expected: ExpectedExitConfig
): Promise<PublicIpResult> {
  const [ipv4Raw, ipv6Raw] = await Promise.all([
    probeSingleIp([
      "https://api4.ipify.org?format=json",
      "https://ipv4.icanhazip.com",
    ]),
    probeSingleIp([
      "https://api6.ipify.org?format=json",
      "https://ipv6.icanhazip.com",
    ]),
  ]);

  const serverSeenIp =
    serverInspect?.clientIp && serverInspect.clientIp !== "unknown"
      ? serverInspect.clientIp
      : null;

  const ipv4 =
    ipv4Raw ??
    (serverSeenIp && /^\d{1,3}(\.\d{1,3}){3}$/.test(serverSeenIp)
      ? serverSeenIp
      : null);

  const ipv6 =
    ipv6Raw && ipv6Raw.includes(":")
      ? ipv6Raw
      : serverSeenIp && serverSeenIp.includes(":")
        ? serverSeenIp
        : null;

  const [ipv4Geo, ipv6Geo] = await Promise.all([
    ipv4 ? fetchGeoInfo(ipv4) : Promise.resolve(null),
    ipv6 ? fetchGeoInfo(ipv6) : Promise.resolve(null),
  ]);

  const expV4 = expected.expectedIpv4.trim();
  const expV6 = expected.expectedIpv6.trim();

  const matchesExpectedIpv4 = expV4 ? ipv4 === expV4 : null;
  const matchesExpectedIpv6 = expV6 ? ipv6 === expV6 : null;

  let ipv6LeakSuspected = false;
  if (ipv6 && ipv6Geo) {
    if (ipv6Geo.anthropicRegionStatus === "restricted") {
      ipv6LeakSuspected = true;
    } else if (
      ipv4Geo &&
      ipv6Geo.countryCode &&
      ipv4Geo.countryCode &&
      ipv6Geo.countryCode !== ipv4Geo.countryCode
    ) {
      ipv6LeakSuspected = true;
    } else if (
      ipv4Geo &&
      ipv4Geo.isAws &&
      !ipv6Geo.isAws &&
      !ipv6Geo.isHosting
    ) {
      // IPv4 exits through AWS EC2, while IPv6 exits directly through a residential ISP
      ipv6LeakSuspected = true;
    } else if (expV6 && ipv6 !== expV6) {
      ipv6LeakSuspected = true;
    }
  }

  return {
    ipv4,
    ipv6,
    serverSeenIp,
    ipv4Geo,
    ipv6Geo,
    matchesExpectedIpv4,
    matchesExpectedIpv6,
    ipv6LeakSuspected,
    ipv4Error: ipv4 ? undefined : "未能获取公网 IPv4（可能仅 IPv6 或探测端点超时）",
    ipv6Error: ipv6 ? undefined : "未检测到公网 IPv6 连通性（纯 IPv4 代理环境下通常属于正常/安全状态）",
  };
}

function randomSubdomain(): string {
  const bytes = new Uint8Array(8);
  if (typeof crypto !== "undefined" && crypto.getRandomValues) {
    crypto.getRandomValues(bytes);
  } else {
    for (let i = 0; i < bytes.length; i++) {
      bytes[i] = Math.floor(Math.random() * 256);
    }
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export async function runDnsLeakProbe(
  exitCountryCode: string | null
): Promise<DnsLeakResult> {
  const resolversMap = new Map<string, DnsResolverEntry>();
  let ednsClientSubnet: { ip: string; geo: string } | null = null;
  let fakeIpSuspected = false;

  // Query two randomized subdomains on edns.ip-api.com to observe recursive DNS resolvers
  const ednsProbes = [0, 1].map(async () => {
    const sub = randomSubdomain();
    const res = await fetchWithTimeout(
      `https://${sub}.edns.ip-api.com/json`,
      {},
      5000
    );
    if (!res || !res.ok) return null;
    try {
      return (await res.json()) as {
        dns?: { ip?: string; geo?: string };
        edns?: { ip?: string; geo?: string };
      };
    } catch {
      return null;
    }
  });

  // Check Cloudflare trace & DoH availability in parallel
  const cfTracePromise = (async () => {
    const res = await fetchWithTimeout(
      "https://1.1.1.1/cdn-cgi/trace",
      {},
      4000
    );
    if (!res || !res.ok) return null;
    const text = await res.text();
    const ipMatch = text.match(/^ip=(.+)$/m);
    const locMatch = text.match(/^loc=(.+)$/m);
    return {
      ip: ipMatch ? ipMatch[1].trim() : null,
      loc: locMatch ? locMatch[1].trim() : null,
    };
  })();

  const dohPromise = (async () => {
    const res = await fetchWithTimeout(
      "https://cloudflare-dns.com/dns-query?name=anthropic.com&type=A",
      {
        headers: { Accept: "application/dns-json" },
      },
      4000
    );
    return Boolean(res && res.ok);
  })();

  const [ednsResults, cfTrace, dohReachable] = await Promise.all([
    Promise.all(ednsProbes),
    cfTracePromise,
    dohPromise,
  ]);

  for (const data of ednsResults) {
    if (!data) continue;
    if (data.dns?.ip) {
      if (isFakeIpAddress(data.dns.ip)) {
        fakeIpSuspected = true;
      }
      if (!resolversMap.has(data.dns.ip)) {
        resolversMap.set(data.dns.ip, {
          ip: data.dns.ip,
          geo: data.dns.geo ?? "Unknown",
          countryCode: null,
          org: null,
          source: "edns.ip-api.com",
        });
      }
    }
    if (data.edns?.ip) {
      if (isFakeIpAddress(data.edns.ip)) {
        fakeIpSuspected = true;
      }
      ednsClientSubnet = {
        ip: data.edns.ip,
        geo: data.edns.geo ?? "Unknown",
      };
    }
  }

  // Enrich discovered resolver IPs with /api/geo for accurate countryCode and org
  const resolverList = Array.from(resolversMap.values());
  const enrichedResolvers = await Promise.all(
    resolverList.map(async (entry) => {
      const geo = await fetchGeoInfo(entry.ip);
      return {
        ...entry,
        countryCode: geo?.countryCode ?? null,
        org: geo?.org ?? geo?.isp ?? null,
        geo:
          geo?.country && geo?.org
            ? `${geo.country} (${geo.countryCode}) · ${geo.org}`
            : entry.geo,
      };
    })
  );

  let countryMismatch = false;
  if (exitCountryCode && enrichedResolvers.length > 0) {
    countryMismatch = enrichedResolvers.some(
      (r) =>
        r.countryCode &&
        r.countryCode.toUpperCase() !== exitCountryCode.toUpperCase()
    );
  }

  const hasRestrictedResolver = enrichedResolvers.some(
    (r) =>
      r.countryCode &&
      ["CN", "HK", "MO", "RU", "IR", "BY"].includes(r.countryCode.toUpperCase())
  );

  let status: DnsLeakResult["status"] = "ok";
  let summary = "DNS 出口与代理出口区域一致，未发现明显泄露。";

  if (enrichedResolvers.length === 0) {
    status = "unavailable";
    summary =
      "未能完成浏览器递归 DNS 探测（可能被广告拦截器、防火墙或严格代理规则拦截），建议配合下方本地命令行验证。";
  } else if (hasRestrictedResolver || countryMismatch) {
    status = "leak";
    summary = hasRestrictedResolver
      ? "检测到受限地区（如国内/高风险区域）的 DNS 递归出口，存在严重 DNS 泄露风险！"
      : "DNS 解析出口国家与公网出口 IP 所在国家不一致，存在 DNS 分流/泄露或 DoH 出口漂移风险。";
  } else if (ednsClientSubnet) {
    status = "warning";
    summary =
      "DNS 解析器区域一致，但携带了 EDNS Client Subnet (ECS) 信息，可能辅助暴露客户端网段。";
  }

  return {
    status,
    resolvers: enrichedResolvers,
    ednsClientSubnet,
    dohReachable,
    cloudflareTraceIp: cfTrace?.ip ?? null,
    cloudflareTraceLoc: cfTrace?.loc ?? null,
    countryMismatch,
    fakeIpSuspected,
    summary,
  };
}

function parseCandidateLine(line: string): WebRtcCandidateInfo | null {
  // Format: candidate:<foundation> <component> <protocol> <priority> <ip> <port> typ <type> ...
  const parts = line.trim().split(/\s+/);
  if (parts.length < 8) return null;
  const protocol = parts[2]?.toLowerCase() ?? "udp";
  const address = parts[4] ?? "";
  const port = Number(parts[5]) || null;
  const typIndex = parts.indexOf("typ");
  const rawType = typIndex !== -1 ? parts[typIndex + 1] : "unknown";
  const type = (
    ["host", "srflx", "prflx", "relay"].includes(rawType) ? rawType : "unknown"
  ) as WebRtcCandidateInfo["type"];

  if (!address) return null;

  const isMdns = address.endsWith(".local");
  const isIpv6 = address.includes(":");
  const isPrivate = isMdns ? true : isPrivateOrReservedIp(address);

  return {
    type,
    protocol,
    address,
    port,
    isMdns,
    isPrivate,
    isIpv6,
  };
}

export async function runWebRtcProbe(
  knownExitIps: string[]
): Promise<WebRtcResult> {
  const startedAt = performance.now();

  if (typeof window === "undefined" || typeof RTCPeerConnection === "undefined") {
    return {
      supported: false,
      publicIpv4s: [],
      publicIpv6s: [],
      localIps: [],
      mdnsHostnames: [],
      candidates: [],
      leakDetected: false,
      leakedIps: [],
      mdnsExposed: false,
      durationMs: Math.round(performance.now() - startedAt),
      error: "当前浏览器已禁用或不支持 WebRTC (RTCPeerConnection)",
    };
  }

  const candidatesMap = new Map<string, WebRtcCandidateInfo>();
  const stunServers = [
    "stun:stun.l.google.com:19302",
    "stun:stun.cloudflare.com:3478",
  ];

  try {
    await new Promise<void>((resolve) => {
      const pc = new RTCPeerConnection({
        iceServers: stunServers.map((urls) => ({ urls })),
      });

      let finished = false;
      const done = () => {
        if (finished) return;
        finished = true;
        try {
          pc.close();
        } catch {
          // ignore
        }
        resolve();
      };

      const timeout = setTimeout(done, 3200);

      pc.onicecandidate = (event) => {
        if (!event.candidate) {
          clearTimeout(timeout);
          done();
          return;
        }
        const parsed = parseCandidateLine(event.candidate.candidate);
        if (parsed) {
          const key = `${parsed.type}:${parsed.address}`;
          if (!candidatesMap.has(key)) {
            candidatesMap.set(key, parsed);
          }
        }
      };

      pc.onicegatheringstatechange = () => {
        if (pc.iceGatheringState === "complete") {
          clearTimeout(timeout);
          done();
        }
      };

      pc.createDataChannel("ipcheck-probe");
      pc.createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .catch(() => {
          clearTimeout(timeout);
          done();
        });
    });
  } catch (err) {
    return {
      supported: true,
      publicIpv4s: [],
      publicIpv6s: [],
      localIps: [],
      mdnsHostnames: [],
      candidates: [],
      leakDetected: false,
      leakedIps: [],
      mdnsExposed: false,
      durationMs: Math.round(performance.now() - startedAt),
      error: err instanceof Error ? err.message : "WebRTC 探测被拦截或失败",
    };
  }

  const candidates = Array.from(candidatesMap.values());
  const publicIpv4s = Array.from(
    new Set(
      candidates
        .filter((c) => !c.isPrivate && !c.isIpv6 && !c.isMdns)
        .map((c) => c.address)
    )
  );
  const publicIpv6s = Array.from(
    new Set(
      candidates
        .filter((c) => !c.isPrivate && c.isIpv6 && !c.isMdns)
        .map((c) => c.address)
    )
  );
  const localIps = Array.from(
    new Set(
      candidates
        .filter((c) => c.isPrivate && !c.isMdns)
        .map((c) => c.address)
    )
  );
  const mdnsHostnames = Array.from(
    new Set(candidates.filter((c) => c.isMdns).map((c) => c.address))
  );

  const normalizedExitSet = new Set(
    knownExitIps.filter(Boolean).map((ip) => ip.trim().toLowerCase())
  );

  const allPublic = [...publicIpv4s, ...publicIpv6s];
  const leakedIps =
    normalizedExitSet.size > 0
      ? allPublic.filter((ip) => !normalizedExitSet.has(ip.toLowerCase()))
      : [];

  return {
    supported: true,
    publicIpv4s,
    publicIpv6s,
    localIps,
    mdnsHostnames,
    candidates,
    leakDetected: leakedIps.length > 0,
    leakedIps,
    mdnsExposed: mdnsHostnames.length > 0,
    durationMs: Math.round(performance.now() - startedAt),
  };
}

function getWebGlInfo(): { vendor: string | null; renderer: string | null } {
  try {
    const canvas = document.createElement("canvas");
    const gl =
      canvas.getContext("webgl") ||
      (canvas.getContext("experimental-webgl") as WebGLRenderingContext | null);
    if (!gl) return { vendor: null, renderer: null };
    const debugInfo = gl.getExtension("WEBGL_debug_renderer_info");
    if (!debugInfo) {
      return {
        vendor: String(gl.getParameter(gl.VENDOR) ?? ""),
        renderer: String(gl.getParameter(gl.RENDERER) ?? ""),
      };
    }
    return {
      vendor: String(gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL) ?? ""),
      renderer: String(gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL) ?? ""),
    };
  } catch {
    return { vendor: null, renderer: null };
  }
}

const COUNTRY_EXPECTED_LANG_PREFIX: Record<string, string[]> = {
  US: ["en"],
  GB: ["en"],
  CA: ["en", "fr"],
  AU: ["en"],
  JP: ["ja", "en"],
  SG: ["en", "zh"],
  DE: ["de", "en"],
  FR: ["fr", "en"],
  KR: ["ko", "en"],
  TW: ["zh", "en"],
  NL: ["nl", "en"],
  IE: ["en"],
};

export function collectBrowserFingerprint(
  acceptLanguage: string | null,
  exitGeo: IpGeoInfo | null
): BrowserFingerprintResult {
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || "Unknown";
  const tzOffset = new Date().getTimezoneOffset();
  const language = navigator.language || "unknown";
  const languages = Array.from(navigator.languages || [language]);
  const webgl = getWebGlInfo();

  const navAny = navigator as Navigator & {
    deviceMemory?: number;
    connection?: { type?: string; effectiveType?: string };
  };

  let timezoneMatchesExitIp: boolean | null = null;
  if (exitGeo?.timezone && tz !== "Unknown") {
    const exitRegionPrefix = exitGeo.timezone.split("/")[0];
    const browserRegionPrefix = tz.split("/")[0];
    // Exact match or same continent/region prefix (e.g., America/Los_Angeles vs America/New_York)
    timezoneMatchesExitIp =
      exitGeo.timezone === tz ||
      (exitRegionPrefix === browserRegionPrefix &&
        exitGeo.countryCode !== "CN" &&
        !tz.includes("Shanghai") &&
        !tz.includes("Chongqing") &&
        !tz.includes("Urumqi"));
  }

  let languageMatchesExitIp: boolean | null = null;
  if (exitGeo?.countryCode) {
    const cc = exitGeo.countryCode.toUpperCase();
    const expectedLangs = COUNTRY_EXPECTED_LANG_PREFIX[cc];
    if (expectedLangs) {
      const primaryPrefix = language.toLowerCase().split("-")[0];
      languageMatchesExitIp = expectedLangs.includes(primaryPrefix);
    }
  }

  const anomalies: string[] = [];
  if (timezoneMatchesExitIp === false) {
    anomalies.push(
      `浏览器时区 (${tz}) 与出口 IP 推定区域 (${exitGeo?.timezone ?? exitGeo?.countryCode}) 不一致，存在明显的跨区代理关联特征`
    );
  }
  if (languageMatchesExitIp === false) {
    anomalies.push(
      `浏览器首选语言 (${language}) 与出口国家 (${exitGeo?.countryCode}) 常见语言不匹配，可能被用作辅助风控信号`
    );
  }
  if (navigator.webdriver) {
    anomalies.push("检测到 navigator.webdriver = true，浏览器处于自动化/无头控制特征状态");
  }
  if (
    exitGeo?.countryCode &&
    !["CN", "HK", "MO", "TW", "SG"].includes(exitGeo.countryCode.toUpperCase()) &&
    (tz === "Asia/Shanghai" || tz === "Asia/Chongqing")
  ) {
    anomalies.push(
      "出口位于海外节点，但系统时区仍为 Asia/Shanghai（UTC+8），属于典型高关联度特征"
    );
  }

  return {
    language,
    languages,
    acceptLanguage,
    timezone: tz,
    timezoneOffsetMinutes: tzOffset,
    screenResolution: `${window.screen.width} × ${window.screen.height}`,
    viewportResolution: `${window.innerWidth} × ${window.innerHeight}`,
    devicePixelRatio: window.devicePixelRatio || 1,
    colorDepth: window.screen.colorDepth || 24,
    platform: navigator.platform || "unknown",
    hardwareConcurrency: navigator.hardwareConcurrency ?? null,
    deviceMemory: navAny.deviceMemory ?? null,
    maxTouchPoints: navigator.maxTouchPoints ?? 0,
    webdriver: Boolean(navigator.webdriver),
    webglVendor: webgl.vendor,
    webglRenderer: webgl.renderer,
    connectionType: navAny.connection?.type ?? null,
    connectionEffectiveType: navAny.connection?.effectiveType ?? null,
    timezoneMatchesExitIp,
    languageMatchesExitIp,
    anomalies,
  };
}
