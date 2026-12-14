import type {
  BrowserFingerprintResult,
  DnsLeakResult,
  ExpectedExitConfig,
  LocalNetworkSelfCheck,
  PublicIpResult,
  RemediationItem,
  RiskFactor,
  RiskLevel,
  ServerInspectResult,
  WebRtcResult,
} from "@/types/audit";

export interface RiskEvaluationInput {
  expectedConfig: ExpectedExitConfig;
  serverInspect: ServerInspectResult | null;
  publicIp: PublicIpResult;
  dnsLeak: DnsLeakResult;
  webrtc: WebRtcResult;
  fingerprint: BrowserFingerprintResult;
  selfCheck: LocalNetworkSelfCheck;
}

export interface RiskEvaluationOutput {
  score: number;
  grade: RiskLevel;
  riskFactors: RiskFactor[];
  remediations: RemediationItem[];
}

export function evaluateAuditRisk(
  input: RiskEvaluationInput
): RiskEvaluationOutput {
  const factors: RiskFactor[] = [];
  const remediations: RemediationItem[] = [];

  const {
    expectedConfig,
    serverInspect,
    publicIp,
    dnsLeak,
    webrtc,
    fingerprint,
    selfCheck,
  } = input;

  const primaryGeo = publicIp.ipv4Geo ?? publicIp.ipv6Geo;

  // 1. Exit IP & Location Risk (Country/Region level cannot be disabled in Anthropic)
  if (primaryGeo?.anthropicRegionStatus === "restricted") {
    factors.push({
      id: "ip-restricted-region",
      category: "ip_location",
      severity: "critical",
      points: 40,
      title: `出口 IP 位于 Anthropic 受限区域 (${primaryGeo.countryCode})`,
      description:
        "Anthropic 强制执行国家/区域级位置推断用于安全与合规风控（无法在设置中关闭）。当前出口位于受限地区，极易直接触发封号或拒绝服务。",
    });
    remediations.push({
      id: "fix-restricted-region",
      priority: "P0",
      category: "出口 IP 与归属地",
      title: "立即切换最终跳板机至 Anthropic 支持的区域",
      action:
        "将第二跳 AWS EC2 出口迁移至 US（美西/美东）、JP（东京）、SG（新加坡）或 EU 支持区域，并确认公网出口路由已生效。",
    });
  }

  if (publicIp.matchesExpectedIpv4 === false) {
    factors.push({
      id: "ip-expected-mismatch",
      category: "ip_location",
      severity: "high",
      points: 25,
      title: "公网 IPv4 与预期 AWS 出口不一致",
      description: `预期出口为 ${expectedConfig.expectedIpv4}，但实际检测到 ${publicIp.ipv4 ?? "无"}。说明流量可能未走完两跳 EC2 链路，或存在分流直连漏网。`,
    });
    remediations.push({
      id: "fix-expected-ip",
      priority: "P0",
      category: "多跳代理路由",
      title: "修正两跳 EC2 转发链，确保 Anthropic 流量从最终节点出站",
      action:
        "检查第一跳到第二跳 EC2 的转发规则（SOCKS5/WireGuard/Shadowsocks/VLESS），核对客户端分流规则中 claude.ai、anthropic.com 与 API 域名是否全部指向最终出口。",
    });
  }

  if (publicIp.ipv6LeakSuspected) {
    factors.push({
      id: "ipv6-leak",
      category: "ip_location",
      severity: "critical",
      points: 26,
      title: "检测到 IPv6 旁路直连泄露风险",
      description: `检测到公网 IPv6 (${publicIp.ipv6}) 与 IPv4 出口归属/ASN 不一致或位于受限地区。双栈环境下浏览器可能优先走本地运营商 IPv6 绕过仅代理 IPv4 的 EC2 跳板。`,
    });
    remediations.push({
      id: "fix-ipv6-leak",
      priority: "P0",
      category: "IPv6 泄露防护",
      title: "禁用本地 IPv6 或在双跳代理中接管/阻断 IPv6",
      action:
        "在本地网卡关闭 IPv6，或在代理客户端开启「阻断 IPv6 / Reject IPv6」规则，防止双栈 Happy Eyeballs 绕过纯 IPv4 代理。",
      command: "sudo sysctl -w net.ipv6.conf.all.disable_ipv6=1",
    });
  }

  if (
    expectedConfig.expectedCountry.trim() &&
    primaryGeo?.countryCode &&
    primaryGeo.countryCode.toUpperCase() !==
      expectedConfig.expectedCountry.trim().toUpperCase()
  ) {
    factors.push({
      id: "ip-country-mismatch",
      category: "ip_location",
      severity: "high",
      points: 15,
      title: `实际出口国家 (${primaryGeo.countryCode}) 与预期 (${expectedConfig.expectedCountry.toUpperCase()}) 不符`,
      description:
        "IP 地理库推断结果与你预期的 AWS Region 国家不一致，可能引发区域跳变风控。",
    });
  }

  if (primaryGeo?.isAws || primaryGeo?.isHosting) {
    factors.push({
      id: "ip-datacenter-asn",
      category: "ip_location",
      severity: "medium",
      points: 14,
      title: primaryGeo.isAws
        ? `出口为 AWS 机房 ASN (${primaryGeo.asn ?? "AS16509/AS14618"})`
        : `出口为云服务商/机房 IP (${primaryGeo.cloudProvider ?? primaryGeo.org ?? "Hosting"})`,
      description:
        "AWS EC2 属于典型云机房 ASN，在 Anthropic 风控模型中基础信誉低于原生住宅/ISP IP；如果同网段或弹性 IP 曾被滥用，极易触发额外风控挑战。",
    });
    remediations.push({
      id: "fix-aws-asn",
      priority: "P1",
      category: "出口 IP 信誉",
      title: "保持固定干净的出口 IP，必要时在第二跳后叠加住宅/ISP 静态出口",
      action:
        "为最终出口 EC2 绑定独立 Elastic IP 且避免频繁更换区域；若账号价值高且频繁遇到风控，建议在第二跳 EC2 后再串接干净的静态住宅/ISP 出口（而非纯共享机房 IP）。",
    });
  }

  if (primaryGeo?.isProxy) {
    factors.push({
      id: "ip-known-proxy",
      category: "ip_location",
      severity: "medium",
      points: 10,
      title: "IP 情报库将其标记为已知代理/VPN 节点",
      description:
        "第三方 IP 情报库已将当前出口标记为 Proxy/VPN，说明该 IP 段可能存在历史滥用记录。",
    });
  }

  // 2. DNS Leak Risk
  if (dnsLeak.status === "leak") {
    factors.push({
      id: "dns-leak-detected",
      category: "dns",
      severity: "critical",
      points: 25,
      title: "检测到 DNS 出口区域泄露 / 不一致",
      description: dnsLeak.summary,
    });
    remediations.push({
      id: "fix-dns-leak",
      priority: "P0",
      category: "DNS 泄露修复",
      title: "强制 DNS 经由第二跳 AWS 出口解析，避免本地运营商 DNS 直连",
      action:
        "关闭浏览器独立的本地 DoH（或将 DoH 流量也强制走代理），在代理端关闭泄露本地网关的 fallback DNS，优先使用远程 SOCKS5h 域名解析（remote DNS）。",
    });
  } else if (dnsLeak.ednsClientSubnet) {
    factors.push({
      id: "dns-edns-subnet",
      category: "dns",
      severity: "medium",
      points: 10,
      title: "DNS 请求携带 EDNS Client Subnet (ECS)",
      description: `上游递归解析器转发了 ECS 网段 (${dnsLeak.ednsClientSubnet.ip})，可能辅助关联真实位置。`,
    });
  }

  // 3. WebRTC Leak Risk
  if (webrtc.leakDetected) {
    factors.push({
      id: "webrtc-ip-leak",
      category: "webrtc",
      severity: "critical",
      points: 28,
      title: `WebRTC STUN 泄露非代理公网 IP (${webrtc.leakedIps.join(", ")})`,
      description:
        "浏览器通过 WebRTC UDP 直接与 STUN 服务器通信，绕过了仅转发 TCP 的代理通道，暴露了真实公网 IP 或前序跳板机 IP！",
    });
    remediations.push({
      id: "fix-webrtc-leak",
      priority: "P0",
      category: "WebRTC 泄露修复",
      title: "限制浏览器 WebRTC 仅使用代理路由或禁用非代理 UDP",
      action:
        "在 Chrome/Edge 使用策略或扩展设置 `disable_non_proxied_udp`（Firefox 将 `media.peerconnection.ice.proxy_only_if_behind_proxy` 设为 `true`），或在两跳 EC2 间使用支持完整 UDP 转发的 WireGuard。",
    });
  } else if (webrtc.localIps.length > 0) {
    factors.push({
      id: "webrtc-local-ip",
      category: "webrtc",
      severity: "low",
      points: 5,
      title: `WebRTC 暴露了内网真实 IP (${webrtc.localIps.join(", ")})`,
      description:
        "浏览器未对局域网地址启用 mDNS 混淆，直接暴露了 RFC1918 内网 IP。",
    });
  }

  // 4. HTTP Proxy Headers
  if (serverInspect && serverInspect.proxyHeaderFindings.length > 0) {
    factors.push({
      id: "http-proxy-headers",
      category: "http_headers",
      severity: "high",
      points: 22,
      title: `检测到 ${serverInspect.proxyHeaderFindings.length} 项代理特征 HTTP 头`,
      description: `发现了 ${serverInspect.proxyHeaderFindings.map((h) => h.name).join(", ")}，说明代理链中的 HTTP 转发器未抹除代理头，可能暴露多跳链路。`,
    });
    remediations.push({
      id: "fix-http-headers",
      priority: "P0",
      category: "HTTP 代理头清理",
      title: "使用透明隧道协议替代明文 HTTP 代理，或剥离 Via / X-Forwarded-For",
      action:
        "在两跳 EC2 之间使用加密隧道（WireGuard / SSH Tunnel / SOCKS5 / Reality 等），避免使用会注入 Via、Forwarded 或追加 X-Forwarded-For 的 HTTP 代理转发。",
    });
  }

  // 5. Browser Fingerprint Consistency
  if (fingerprint.timezoneMatchesExitIp === false) {
    factors.push({
      id: "fp-timezone-mismatch",
      category: "fingerprint",
      severity: "medium",
      points: 10,
      title: `浏览器时区 (${fingerprint.timezone}) 与出口区域不匹配`,
      description:
        "客户端系统时区与出口 IP 所在地理时区显著偏离，容易与其它代理特征叠加触发风控。",
    });
    remediations.push({
      id: "fix-fingerprint",
      priority: "P2",
      category: "浏览器指纹一致性",
      title: "对齐浏览器/系统时区与语言，使用独立浏览器 Profile",
      action:
        "为 Claude 准备独立浏览器 Profile，将时区与 Accept-Language 对齐出口节点区域（例如美西节点对齐 America/Los_Angeles 与 en-US），避免在同一浏览器混登国内业务。",
    });
  }

  if (fingerprint.languageMatchesExitIp === false) {
    factors.push({
      id: "fp-language-mismatch",
      category: "fingerprint",
      severity: "low",
      points: 5,
      title: `浏览器首选语言 (${fingerprint.language}) 与出口国家不匹配`,
      description:
        "首选语言与出口国家主流语言不一致，单独影响较小，但在高风控场景下会作为辅助关联维度。",
    });
  }

  if (fingerprint.webdriver) {
    factors.push({
      id: "fp-webdriver",
      category: "fingerprint",
      severity: "high",
      points: 15,
      title: "检测到自动化浏览器标记 (navigator.webdriver)",
      description:
        "当前浏览器暴露了自动化驱动特征，极易被反滥用系统拦截。",
    });
  }

  // 6. Local Network Self-Check & Anthropic New Checks (tun0, fake-ip, LinkProperties, mDNS)
  if (selfCheck.hasTunInterface) {
    factors.push({
      id: "local-tun0",
      category: "local_proxy",
      severity: "high",
      points: 12,
      title: "本地存在 tun0 / 虚拟 VPN 网卡特征",
      description:
        "Anthropic 近期强化了对 tun0 / utun 虚拟网卡及 Android LinkProperties 的检测，客户端可直接枚举本机网络接口识别透明代理。",
    });
    remediations.push({
      id: "fix-tun0",
      priority: "P1",
      category: "本地代理特征 (tun0 / LinkProperties)",
      title: "优先采用旁路由/网关级代理，避免在本机或手机直接拉起 TUN/VPN 网卡",
      action:
        "在路由器/旁路由或独立网关层完成到第一跳 EC2 的加密转发，让终端设备仅看到普通物理 Wi-Fi/以太网口，不产生 tun0/utun 网卡与 VPN LinkProperties。",
    });
  }

  if (selfCheck.hasFakeIpDns) {
    factors.push({
      id: "local-fake-ip",
      category: "local_proxy",
      severity: "medium",
      points: 10,
      title: "启用了 Fake-IP DNS (198.18.0.0/15)",
      description:
        "Fake-IP 模式下本机解析域名返回 198.18.x.x 保留段地址，极易被本地客户端或系统级网络探针识别为代理接管。",
    });
    remediations.push({
      id: "fix-fake-ip",
      priority: "P1",
      category: "DNS 模式优化",
      title: "对 Anthropic 相关域名改用 Redir-Host / 真实 IP 解析",
      action:
        "在代理配置中将 anthropic.com、claude.ai、claude.com 加入 fake-ip-filter，或改用网关级真实 DNS 解析，避免终端看到 198.18.0.0/15 假地址。",
    });
  }

  if (selfCheck.hasFullRouteTakeover) {
    factors.push({
      id: "local-full-takeover",
      category: "local_proxy",
      severity: "medium",
      points: 8,
      title: "本机路由表存在全流量接管特征",
      description:
        "0.0.0.0/1 + 128.0.0.0/1 或默认路由指向虚拟网卡，属于典型全局 VPN/TUN 接管特征。",
    });
  }

  if (selfCheck.hasMdnsNeighbors || webrtc.mdnsExposed) {
    factors.push({
      id: "mdns-multicast-risk",
      category: "mdns",
      severity: selfCheck.hasMdnsNeighbors ? "high" : "low",
      points: selfCheck.hasMdnsNeighbors ? 15 : 4,
      title: selfCheck.hasMdnsNeighbors
        ? "局域网 mDNS (224.0.0.251:5353) 存在大量同网段邻居"
        : "浏览器 WebRTC 触发了 .local mDNS 候选地址",
      description:
        "Anthropic 近期新增 mDNS 组播（224.0.0.251:5353）探针，用于统计同一局域网邻居数量以识别机房/云手机/群控环境。",
    });
    remediations.push({
      id: "fix-mdns",
      priority: selfCheck.hasMdnsNeighbors ? "P1" : "P2",
      category: "mDNS 组播隔离 (224.0.0.251:5353)",
      title: "在路由器开启 AP 隔离或通过防火墙限制非必要 mDNS 组播邻居暴露",
      action:
        "若使用云手机、共享 Wi-Fi 或机房内网，务必开启 VLAN/AP 客户端隔离，或按需管控 UDP 5353（224.0.0.251 / ff02::fb），避免客户端扫描出异常密集的同网段设备。",
      command:
        "sudo iptables -A OUTPUT -d 224.0.0.251 -p udp --dport 5353 -j DROP",
    });
  }

  if (selfCheck.isAndroidClient) {
    factors.push({
      id: "android-client-surface",
      category: "local_proxy",
      severity: "high",
      points: 10,
      title: "使用 Android 官方客户端（高强度设备本地风控面）",
      description:
        "Android 端除流量外还会检测 LinkProperties、WAPI、Widevine 硬件 ID、输入法、SIM/IMEI TAC、AppSetId 与硬件证明（Play Integrity / Key Attestation），纯代理无法覆盖。",
    });
    remediations.push({
      id: "fix-android-client",
      priority: "P1",
      category: "客户端形态选择",
      title: "优先使用桌面 Web 浏览器访问，避免在修改/群控 Android 环境登录",
      action:
        "桌面 Web 端无法读取 WAPI、Widevine 硬件 ID、SIM、IMEI TAC、AppSetId 等底层字段；若必须用 Android 客户端，需确保实体真机、未 Root/未触发硬件证明异常且网络层在路由器侧代理。",
    });
  }

  // Always include a baseline P2 hygiene recommendation for 2-hop AWS EC2 users if not already crowded
  if (remediations.length === 0) {
    remediations.push({
      id: "fix-baseline-hygiene",
      priority: "P2",
      category: "双跳 AWS EC2 常规加固",
      title: "定期复测 IPv6 / WebRTC / DNS 并在网关层隐藏本地代理特征",
      action:
        "当前流量层未发现严重泄露。建议持续保持固定出口 Elastic IP、关闭本地 IPv6、并按下方命令行清单核验本机是否存在 tun0 与 Fake-IP 特征。",
    });
  }

  const rawScore = factors.reduce((sum, f) => sum + f.points, 0);
  const score = Math.min(100, rawScore);

  let grade: RiskLevel = "low";
  if (score >= 65) grade = "critical";
  else if (score >= 40) grade = "high";
  else if (score >= 18) grade = "medium";

  // Sort remediations by priority P0 -> P1 -> P2
  const priorityOrder = { P0: 0, P1: 1, P2: 2 };
  remediations.sort((a, b) => priorityOrder[a.priority] - priorityOrder[b.priority]);

  // Sort risk factors by points descending
  factors.sort((a, b) => b.points - a.points);

  return {
    score,
    grade,
    riskFactors: factors,
    remediations,
  };
}
