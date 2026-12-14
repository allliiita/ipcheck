"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  collectBrowserFingerprint,
  runDnsLeakProbe,
  runPublicIpProbe,
  runServerInspect,
  runWebRtcProbe,
} from "@/lib/probes";
import { formatReportAsMarkdown } from "@/lib/report-export";
import { evaluateAuditRisk } from "@/lib/risk-engine";
import type {
  AuditReport,
  BrowserFingerprintResult,
  DnsLeakResult,
  ExpectedExitConfig,
  LocalNetworkSelfCheck,
  PublicIpResult,
  RiskLevel,
  ServerInspectResult,
  WebRtcResult,
} from "@/types/audit";
import { CopyCommand } from "./CopyCommand";
import { DeviceBoundarySection } from "./DeviceBoundarySection";
import { LocalCommandsPanel } from "./LocalCommandsPanel";

const STORAGE_KEY = "ipcheck_expected_aws_config_v1";

const DEFAULT_EXPECTED: ExpectedExitConfig = {
  expectedIpv4: "",
  expectedIpv6: "",
  expectedCountry: "",
};

const DEFAULT_SELF_CHECK: LocalNetworkSelfCheck = {
  hasTunInterface: false,
  hasFakeIpDns: false,
  hasFullRouteTakeover: false,
  isAndroidClient: false,
  hasMdnsNeighbors: false,
};

const GRADE_META: Record<RiskLevel, { label: string; badgeClass: string }> = {
  low: { label: "低风险", badgeClass: "badge-low" },
  medium: { label: "中风险", badgeClass: "badge-medium" },
  high: { label: "高风险", badgeClass: "badge-high" },
  critical: { label: "极高风险", badgeClass: "badge-critical" },
};

interface RawProbeData {
  id: string;
  timestamp: string;
  durationMs: number;
  serverInspect: ServerInspectResult | null;
  publicIp: PublicIpResult;
  dnsLeak: DnsLeakResult;
  webrtc: WebRtcResult;
  fingerprint: BrowserFingerprintResult;
}

export function AuditWorkbench() {
  const [expectedConfig, setExpectedConfig] =
    useState<ExpectedExitConfig>(DEFAULT_EXPECTED);
  const [selfCheck, setSelfCheck] =
    useState<LocalNetworkSelfCheck>(DEFAULT_SELF_CHECK);
  const [rawProbe, setRawProbe] = useState<RawProbeData | null>(null);
  const [isRunning, setIsRunning] = useState<boolean>(true);
  const [runCount, setRunCount] = useState<number>(0);
  const [copyStatus, setCopyStatus] = useState<"idle" | "md" | "json">("idle");

  const updateExpectedField = (
    field: keyof ExpectedExitConfig,
    value: string
  ) => {
    setExpectedConfig((prev) => {
      const next = { ...prev, [field]: value };
      try {
        localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
      } catch {
        // ignore
      }
      return next;
    });
  };

  const executeProbes = useCallback(async (config: ExpectedExitConfig) => {
    const startedAt = performance.now();
    const serverInspect = await runServerInspect();
    const publicIp = await runPublicIpProbe(serverInspect, config);

    const primaryGeo = publicIp.ipv4Geo ?? publicIp.ipv6Geo;
    const exitCountryCode =
      primaryGeo?.countryCode ?? serverInspect?.vercelGeo.country ?? null;

    const knownExitIps = [
      publicIp.ipv4,
      publicIp.ipv6,
      publicIp.serverSeenIp,
    ].filter((x): x is string => Boolean(x));

    const [dnsLeak, webrtc] = await Promise.all([
      runDnsLeakProbe(exitCountryCode),
      runWebRtcProbe(knownExitIps),
    ]);

    const fingerprint = collectBrowserFingerprint(
      serverInspect?.acceptLanguage ?? null,
      primaryGeo
    );

    const durationMs = Math.round(performance.now() - startedAt);

    return {
      id: `audit-${Date.now()}`,
      timestamp: new Date().toISOString(),
      durationMs,
      serverInspect,
      publicIp,
      dnsLeak,
      webrtc,
      fingerprint,
    } satisfies RawProbeData;
  }, []);

  const runFullAudit = useCallback(async () => {
    setIsRunning(true);
    try {
      const result = await executeProbes(expectedConfig);
      setRawProbe(result);
      setRunCount((c) => c + 1);
    } finally {
      setIsRunning(false);
    }
  }, [executeProbes, expectedConfig]);

  useEffect(() => {
    let cancelled = false;

    const boot = async () => {
      let initialConfig = DEFAULT_EXPECTED;
      try {
        const saved = localStorage.getItem(STORAGE_KEY);
        if (saved) {
          const parsed = JSON.parse(saved) as Partial<ExpectedExitConfig>;
          initialConfig = {
            expectedIpv4: parsed.expectedIpv4 ?? "",
            expectedIpv6: parsed.expectedIpv6 ?? "",
            expectedCountry: parsed.expectedCountry ?? "",
          };
        }
      } catch {
        // ignore storage errors
      }

      const result = await executeProbes(initialConfig);
      if (cancelled) return;
      setExpectedConfig(initialConfig);
      setRawProbe(result);
      setRunCount((c) => c + 1);
      setIsRunning(false);
    };

    void boot();
    return () => {
      cancelled = true;
    };
  }, [executeProbes]);

  // Recompute comparison & risk score dynamically whenever expectedConfig or selfCheck changes
  const report: AuditReport | null = useMemo(() => {
    if (!rawProbe) return null;

    const expV4 = expectedConfig.expectedIpv4.trim();
    const expV6 = expectedConfig.expectedIpv6.trim();

    const updatedPublicIp: PublicIpResult = {
      ...rawProbe.publicIp,
      matchesExpectedIpv4: expV4 ? rawProbe.publicIp.ipv4 === expV4 : null,
      matchesExpectedIpv6: expV6 ? rawProbe.publicIp.ipv6 === expV6 : null,
      ipv6LeakSuspected:
        rawProbe.publicIp.ipv6LeakSuspected ||
        Boolean(expV6 && rawProbe.publicIp.ipv6 && rawProbe.publicIp.ipv6 !== expV6),
    };

    const evaluation = evaluateAuditRisk({
      expectedConfig,
      serverInspect: rawProbe.serverInspect,
      publicIp: updatedPublicIp,
      dnsLeak: rawProbe.dnsLeak,
      webrtc: rawProbe.webrtc,
      fingerprint: rawProbe.fingerprint,
      selfCheck,
    });

    return {
      id: rawProbe.id,
      timestamp: rawProbe.timestamp,
      durationMs: rawProbe.durationMs,
      expectedConfig,
      serverInspect: rawProbe.serverInspect,
      publicIp: updatedPublicIp,
      dnsLeak: rawProbe.dnsLeak,
      webrtc: rawProbe.webrtc,
      fingerprint: rawProbe.fingerprint,
      selfCheck,
      ...evaluation,
    };
  }, [rawProbe, expectedConfig, selfCheck]);

  const handleCopyMarkdown = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(formatReportAsMarkdown(report));
      setCopyStatus("md");
      setTimeout(() => setCopyStatus("idle"), 2000);
    } catch {
      // ignore
    }
  };

  const handleCopyJson = async () => {
    if (!report) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(report, null, 2));
      setCopyStatus("json");
      setTimeout(() => setCopyStatus("idle"), 2000);
    } catch {
      // ignore
    }
  };

  const primaryGeo = report?.publicIp.ipv4Geo ?? report?.publicIp.ipv6Geo ?? null;

  return (
    <main className="page-shell">
      <header className="site-header">
        <div className="header-top">
          <div>
            <h1 className="site-title">Anthropic / Claude 代理与风控流量检测</h1>
            <p className="site-subtitle">
              面向多跳 AWS EC2 代理链路的实用诊断工具：实时检测出口 IPv4/IPv6、归属地与 ASN 风险、DNS 泄露、WebRTC 泄露、HTTP 代理头、浏览器指纹一致性，并提供 tun0 / Fake-IP / mDNS 组播自查与优先级修复建议。
            </p>
          </div>
          <div className="header-actions">
            <button
              id="btn-rerun-audit"
              type="button"
              className="btn btn-primary"
              onClick={runFullAudit}
              disabled={isRunning}
            >
              {isRunning ? "正在检测..." : "重新检测"}
            </button>
            <button
              id="btn-copy-md"
              type="button"
              className="btn btn-secondary"
              onClick={handleCopyMarkdown}
              disabled={!report}
            >
              {copyStatus === "md" ? "已复制 Markdown" : "复制检测报告"}
            </button>
            <button
              id="btn-copy-json"
              type="button"
              className="btn btn-secondary"
              onClick={handleCopyJson}
              disabled={!report}
            >
              {copyStatus === "json" ? "已复制 JSON" : "复制 JSON"}
            </button>
          </div>
        </div>
      </header>

      {/* Expected AWS Exit Configuration */}
      <section className="config-bar" aria-label="预期 AWS 出口配置">
        <div className="field-group">
          <label className="field-label" htmlFor="input-expected-ipv4">
            预期第二跳 AWS 出口 IPv4（选填，用于自动比对）
          </label>
          <input
            id="input-expected-ipv4"
            className="field-input"
            type="text"
            placeholder="例如 54.183.12.34"
            value={expectedConfig.expectedIpv4}
            onChange={(e) => updateExpectedField("expectedIpv4", e.target.value)}
          />
        </div>
        <div className="field-group">
          <label className="field-label" htmlFor="input-expected-ipv6">
            预期出口 IPv6（选填，纯 IPv4 代理可留空）
          </label>
          <input
            id="input-expected-ipv6"
            className="field-input"
            type="text"
            placeholder="例如 2600:1f18:..."
            value={expectedConfig.expectedIpv6}
            onChange={(e) => updateExpectedField("expectedIpv6", e.target.value)}
          />
        </div>
        <div className="field-group">
          <label className="field-label" htmlFor="input-expected-country">
            预期出口国家代码（选填）
          </label>
          <input
            id="input-expected-country"
            className="field-input"
            type="text"
            maxLength={2}
            placeholder="例如 US / JP / SG"
            value={expectedConfig.expectedCountry}
            onChange={(e) =>
              updateExpectedField("expectedCountry", e.target.value.toUpperCase())
            }
          />
        </div>
      </section>

      {isRunning && !report ? (
        <div className="loading-bar" role="status">
          <span className="spinner" aria-hidden="true" />
          正在并发探测公网 IPv4/IPv6、递归 DNS 出口、WebRTC ICE 候选地址、HTTP 代理头与浏览器指纹...
        </div>
      ) : null}

      {report ? (
        <>
          {/* Risk Summary */}
          <section className="summary-grid" aria-label="综合风险评估">
            <div className="panel score-panel">
              <div className="score-header">
                <span className="panel-eyebrow">综合风险评分</span>
                <span className={`badge ${GRADE_META[report.grade].badgeClass}`}>
                  {GRADE_META[report.grade].label}
                </span>
              </div>
              <div>
                <div className="score-number-row">
                  <span className="score-value mono">{report.score}</span>
                  <span className="score-max mono">/ 100</span>
                </div>
                <div className="score-meter" style={{ marginTop: 12 }}>
                  <div
                    className={`score-meter-fill ${report.grade}`}
                    style={{ width: `${Math.max(4, report.score)}%` }}
                  />
                </div>
              </div>
              <div className="score-meta">
                <span>第 {runCount} 次检测 · 耗时 {report.durationMs}ms</span>
                <span>{new Date(report.timestamp).toLocaleTimeString("zh-CN")}</span>
              </div>
            </div>

            <div className="panel">
              <div className="score-header">
                <span className="panel-eyebrow">
                  风险触发项明细 ({report.riskFactors.length})
                </span>
                <span className="section-caption">分数越高代表风控暴露面越大</span>
              </div>
              {report.riskFactors.length === 0 ? (
                <div className="callout-box" style={{ marginTop: 12 }}>
                  当前未触发流量层高风险项。请结合下方「本地网络特征自查」核对本机是否存在 tun0 / Fake-IP / mDNS 邻居暴露。
                </div>
              ) : (
                <div className="factors-list">
                  {report.riskFactors.map((factor) => (
                    <div key={factor.id} className="factor-item">
                      <div>
                        <div className="factor-title">{factor.title}</div>
                        <div className="factor-desc">{factor.description}</div>
                      </div>
                      <span
                        className={`factor-points ${GRADE_META[factor.severity].badgeClass}`}
                      >
                        +{factor.points}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </section>

          {/* Prioritized Remediation */}
          <section className="section-block" aria-labelledby="remediation-heading">
            <div className="section-heading-row">
              <h2 id="remediation-heading" className="section-title">
                修复建议（按优先级排列）
              </h2>
              <span className="section-caption">
                P0 立即处理 · P1 强烈建议 · P2 常规加固
              </span>
            </div>
            <div className="remediation-list">
              {report.remediations.map((item) => (
                <article key={item.id} className="remediation-card">
                  <div className="remediation-head">
                    <span className={`priority-tag priority-${item.priority}`}>
                      {item.priority}
                    </span>
                    <span className="remediation-title">{item.title}</span>
                    <span className="remediation-cat">{item.category}</span>
                  </div>
                  <p className="remediation-body">{item.action}</p>
                  {item.command ? <CopyCommand command={item.command} /> : null}
                </article>
              ))}
            </div>
          </section>

          {/* 6 Core Diagnostic Cards */}
          <section className="section-block" aria-labelledby="diagnostics-heading">
            <div className="section-heading-row">
              <h2 id="diagnostics-heading" className="section-title">
                流量与代理核心检测项
              </h2>
              <span className="section-caption">
                所有探测均在当前浏览器与服务端实时执行，不存储用户历史记录
              </span>
            </div>

            <div className="diag-grid">
              {/* 1. Public IPv4 / IPv6 & Exit Location */}
              <article className="diag-card">
                <div className="diag-card-head">
                  <div>
                    <h3 className="diag-card-title">
                      1. 公网 IPv4 / IPv6 与位置推断风险
                    </h3>
                    <p className="diag-card-sub">
                      对比预期 AWS EC2 出口并评估 ASN / 地区合规风险
                    </p>
                  </div>
                  <span
                    className={`badge ${
                      primaryGeo?.anthropicRegionStatus === "restricted" ||
                      report.publicIp.ipv6LeakSuspected
                        ? "badge-critical"
                        : report.publicIp.matchesExpectedIpv4 === false
                          ? "badge-high"
                          : primaryGeo?.isAws || primaryGeo?.isHosting
                            ? "badge-medium"
                            : "badge-low"
                    }`}
                  >
                    {primaryGeo?.anthropicRegionStatus === "restricted"
                      ? "受限地区"
                      : report.publicIp.ipv6LeakSuspected
                        ? "IPv6 泄露"
                        : report.publicIp.matchesExpectedIpv4 === false
                          ? "与预期不符"
                          : primaryGeo?.isAws
                            ? "AWS 机房"
                            : "已检测"}
                  </span>
                </div>

                <div className="kv-list">
                  <div className="kv-row">
                    <span className="kv-key">公网 IPv4</span>
                    <span className="kv-val mono">
                      {report.publicIp.ipv4 ?? "未检测到"}
                    </span>
                  </div>
                  {report.expectedConfig.expectedIpv4 ? (
                    <div className="kv-row">
                      <span className="kv-key">预期 IPv4 比对</span>
                      <span className="kv-val">
                        {report.publicIp.matchesExpectedIpv4
                          ? "一致（命中预期出口）"
                          : `不一致（预期 ${report.expectedConfig.expectedIpv4}）`}
                      </span>
                    </div>
                  ) : null}
                  <div className="kv-row">
                    <span className="kv-key">公网 IPv6</span>
                    <span className="kv-val mono">
                      {report.publicIp.ipv6 ?? "无（纯 IPv4 出口更安全）"}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">推定归属地</span>
                    <span className="kv-val">
                      {primaryGeo
                        ? `${primaryGeo.country ?? "-"} (${primaryGeo.countryCode ?? "-"}) ${primaryGeo.region ?? ""} ${primaryGeo.city ?? ""}`
                        : "未能解析"}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">ASN / 运营商</span>
                    <span className="kv-val mono">
                      {primaryGeo
                        ? `${primaryGeo.asn ?? "-"} · ${primaryGeo.org ?? primaryGeo.isp ?? "-"}`
                        : "-"}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">云机房 / AWS 识别</span>
                    <span className="kv-val">
                      {primaryGeo?.isAws
                        ? "Amazon AWS (机房 ASN)"
                        : primaryGeo?.isHosting
                          ? `${primaryGeo.cloudProvider ?? "机房/数据中心"}`
                          : "非已知机房 ASN"}
                    </span>
                  </div>
                </div>

                <div className="callout-box warn">
                  <strong>位置推断说明（不可关闭）：</strong>
                  Anthropic 强制基于出口 IP 进行<strong>国家/区域级位置推断</strong>用于安全与合规风控，用户无法在账户设置中关闭。AWS EC2 属于数据中心 ASN，建议保持固定 Elastic IP 并杜绝 IPv6 旁路直连。
                </div>
              </article>

              {/* 2. DNS Leak */}
              <article className="diag-card">
                <div className="diag-card-head">
                  <div>
                    <h3 className="diag-card-title">2. DNS 泄露（系统与浏览器）</h3>
                    <p className="diag-card-sub">
                      检测递归 DNS 出口国家、EDNS Client Subnet 与 DoH 状态
                    </p>
                  </div>
                  <span
                    className={`badge ${
                      report.dnsLeak.status === "leak"
                        ? "badge-critical"
                        : report.dnsLeak.status === "warning"
                          ? "badge-medium"
                          : report.dnsLeak.status === "unavailable"
                            ? "badge-neutral"
                            : "badge-low"
                    }`}
                  >
                    {report.dnsLeak.status === "leak"
                      ? "发现泄露"
                      : report.dnsLeak.status === "warning"
                        ? "存在提示"
                        : report.dnsLeak.status === "unavailable"
                          ? "探测受限"
                          : "正常"}
                  </span>
                </div>

                <div className="kv-list">
                  <div className="kv-row">
                    <span className="kv-key">递归 DNS 出口</span>
                    <span className="kv-val mono">
                      {report.dnsLeak.resolvers.length > 0
                        ? report.dnsLeak.resolvers
                            .map((r) => `${r.ip} (${r.countryCode ?? "?"})`)
                            .join(", ")
                        : "未获取到（可能被拦截）"}
                    </span>
                  </div>
                  {report.dnsLeak.resolvers.length > 0 ? (
                    <div className="kv-row">
                      <span className="kv-key">解析器归属</span>
                      <span className="kv-val">
                        {report.dnsLeak.resolvers.map((r) => r.geo).join(" / ")}
                      </span>
                    </div>
                  ) : null}
                  <div className="kv-row">
                    <span className="kv-key">EDNS Client Subnet</span>
                    <span className="kv-val mono">
                      {report.dnsLeak.ednsClientSubnet
                        ? `${report.dnsLeak.ednsClientSubnet.ip} (${report.dnsLeak.ednsClientSubnet.geo})`
                        : "未暴露 ECS"}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Cloudflare Trace 出口</span>
                    <span className="kv-val mono">
                      {report.dnsLeak.cloudflareTraceIp
                        ? `${report.dnsLeak.cloudflareTraceIp} (${report.dnsLeak.cloudflareTraceLoc ?? "-"})`
                        : "-"}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">DoH (1.1.1.1) 连通性</span>
                    <span className="kv-val">
                      {report.dnsLeak.dohReachable === true
                        ? "可达"
                        : report.dnsLeak.dohReachable === false
                          ? "不可达"
                          : "-"}
                    </span>
                  </div>
                </div>

                <div
                  className={`callout-box ${
                    report.dnsLeak.status === "leak" ? "danger" : ""
                  }`}
                >
                  {report.dnsLeak.summary}
                </div>
              </article>

              {/* 3. WebRTC Leak */}
              <article className="diag-card">
                <div className="diag-card-head">
                  <div>
                    <h3 className="diag-card-title">3. WebRTC 泄露检测</h3>
                    <p className="diag-card-sub">
                      STUN UDP 探针检查是否绕过代理暴露真实 IP 或 .local mDNS
                    </p>
                  </div>
                  <span
                    className={`badge ${
                      report.webrtc.leakDetected
                        ? "badge-critical"
                        : report.webrtc.localIps.length > 0
                          ? "badge-medium"
                          : "badge-low"
                    }`}
                  >
                    {report.webrtc.leakDetected
                      ? "公网 IP 泄露"
                      : !report.webrtc.supported
                        ? "已禁用"
                        : "未泄露公网 IP"}
                  </span>
                </div>

                <div className="kv-list">
                  <div className="kv-row">
                    <span className="kv-key">WebRTC 公网 IPv4</span>
                    <span className="kv-val mono">
                      {report.webrtc.publicIpv4s.join(", ") || "无"}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">WebRTC 公网 IPv6</span>
                    <span className="kv-val mono">
                      {report.webrtc.publicIpv6s.join(", ") || "无"}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">内网真实 IP (RFC1918)</span>
                    <span className="kv-val mono">
                      {report.webrtc.localIps.join(", ") || "未暴露"}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">mDNS 混淆主机名 (.local)</span>
                    <span className="kv-val mono">
                      {report.webrtc.mdnsHostnames.join(", ") || "无"}
                    </span>
                  </div>
                </div>

                <div
                  className={`callout-box ${
                    report.webrtc.leakDetected ? "danger" : ""
                  }`}
                >
                  {report.webrtc.leakDetected
                    ? `高危：WebRTC 暴露了与 HTTP 出口不一致的公网 IP (${report.webrtc.leakedIps.join(", ")})，说明 UDP 流量绕过了你的双跳 AWS 代理！`
                    : report.webrtc.error
                      ? report.webrtc.error
                      : "WebRTC 未暴露非代理公网 IP。若两跳代理仅转发 TCP，仍建议在浏览器开启 WebRTC 仅走代理策略。"}
                </div>
              </article>

              {/* 4. HTTP Proxy Headers */}
              <article className="diag-card">
                <div className="diag-card-head">
                  <div>
                    <h3 className="diag-card-title">4. HTTP 代理相关头</h3>
                    <p className="diag-card-sub">
                      服务端实测 Via / Forwarded / 多跳 X-Forwarded-For 等头
                    </p>
                  </div>
                  <span
                    className={`badge ${
                      report.serverInspect &&
                      report.serverInspect.proxyHeaderFindings.length > 0
                        ? "badge-high"
                        : "badge-low"
                    }`}
                  >
                    {report.serverInspect &&
                    report.serverInspect.proxyHeaderFindings.length > 0
                      ? `发现 ${report.serverInspect.proxyHeaderFindings.length} 项`
                      : "干净"}
                  </span>
                </div>

                <div className="kv-list">
                  <div className="kv-row">
                    <span className="kv-key">服务端观测客户端 IP</span>
                    <span className="kv-val mono">
                      {report.serverInspect?.clientIp ?? "-"}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">X-Forwarded-For 链路</span>
                    <span className="kv-val mono">
                      {report.serverInspect?.forwardedChain.join(" -> ") || "单跳直达"}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">Vercel Edge 观测地区</span>
                    <span className="kv-val">
                      {report.serverInspect?.vercelGeo.country
                        ? `${report.serverInspect.vercelGeo.country} / ${report.serverInspect.vercelGeo.city ?? "-"} (AS${report.serverInspect.vercelGeo.asNumber ?? "-"})`
                        : "本地/非 Vercel Edge 环境"}
                    </span>
                  </div>
                </div>

                {report.serverInspect &&
                report.serverInspect.proxyHeaderFindings.length > 0 ? (
                  <div className="callout-box danger">
                    {report.serverInspect.proxyHeaderFindings.map((f) => (
                      <div key={f.name}>
                        <strong className="mono">{f.name}</strong>:{" "}
                        <span className="mono">{f.value}</span> — {f.reason}
                      </div>
                    ))}
                  </div>
                ) : (
                  <div className="callout-box">
                    未检测到 Via、Forwarded、Proxy-Connection 或上游追加的多跳 X-Forwarded-For 代理泄露头。
                  </div>
                )}

                {report.serverInspect ? (
                  <details>
                    <summary className="details-toggle">
                      查看服务端收到的完整 HTTP 请求头
                    </summary>
                    <pre className="raw-headers-box mono">
                      {Object.entries(report.serverInspect.allHeaders)
                        .sort(([a], [b]) => a.localeCompare(b))
                        .map(([k, v]) => `${k}: ${v}`)
                        .join("\n")}
                    </pre>
                  </details>
                ) : null}
              </article>

              {/* 5. Browser Fingerprint */}
              <article className="diag-card">
                <div className="diag-card-head">
                  <div>
                    <h3 className="diag-card-title">5. 浏览器指纹简要关联项</h3>
                    <p className="diag-card-sub">
                      核对语言、时区、分辨率与出口 IP 地理区域是否矛盾
                    </p>
                  </div>
                  <span
                    className={`badge ${
                      report.fingerprint.webdriver
                        ? "badge-high"
                        : report.fingerprint.anomalies.length > 0
                          ? "badge-medium"
                          : "badge-low"
                    }`}
                  >
                    {report.fingerprint.anomalies.length > 0
                      ? `${report.fingerprint.anomalies.length} 项偏差`
                      : "基本一致"}
                  </span>
                </div>

                <div className="kv-list">
                  <div className="kv-row">
                    <span className="kv-key">浏览器语言 / Accept-Language</span>
                    <span className="kv-val mono">
                      {report.fingerprint.language} /{" "}
                      {report.fingerprint.acceptLanguage?.split(",")[0] ?? "-"}
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">系统时区</span>
                    <span className="kv-val mono">
                      {report.fingerprint.timezone} (UTC
                      {report.fingerprint.timezoneOffsetMinutes <= 0 ? "+" : "-"}
                      {Math.abs(report.fingerprint.timezoneOffsetMinutes / 60)})
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">屏幕 / 视口分辨率</span>
                    <span className="kv-val mono">
                      {report.fingerprint.screenResolution} (@
                      {report.fingerprint.devicePixelRatio}x)
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">平台 / CPU / 内存</span>
                    <span className="kv-val mono">
                      {report.fingerprint.platform} ·{" "}
                      {report.fingerprint.hardwareConcurrency ?? "?"}核 ·{" "}
                      {report.fingerprint.deviceMemory ?? "?"}GB
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">WebGL 渲染器</span>
                    <span className="kv-val mono">
                      {report.fingerprint.webglRenderer ?? "不可用"}
                    </span>
                  </div>
                </div>

                {report.fingerprint.anomalies.length > 0 ? (
                  <div className="callout-box warn">
                    {report.fingerprint.anomalies.map((a, idx) => (
                      <div key={idx}>• {a}</div>
                    ))}
                  </div>
                ) : (
                  <div className="callout-box">
                    时区、语言与出口区域未见明显冲突，未检测到 navigator.webdriver 自动化标记。
                  </div>
                )}
              </article>

              {/* 6. mDNS Multicast Risk */}
              <article className="diag-card">
                <div className="diag-card-head">
                  <div>
                    <h3 className="diag-card-title">
                      6. mDNS 组播风险（224.0.0.251:5353）
                    </h3>
                    <p className="diag-card-sub">
                      针对机房 / 云手机 / 共享局域网的同网段邻居计数风控
                    </p>
                  </div>
                  <span
                    className={`badge ${
                      selfCheck.hasMdnsNeighbors
                        ? "badge-high"
                        : report.webrtc.mdnsExposed
                          ? "badge-medium"
                          : "badge-neutral"
                    }`}
                  >
                    {selfCheck.hasMdnsNeighbors
                      ? "邻居密集风险"
                      : report.webrtc.mdnsExposed
                        ? "检测到 .local"
                        : "需本地核验"}
                  </span>
                </div>

                <div className="kv-list">
                  <div className="kv-row">
                    <span className="kv-key">目标组播地址</span>
                    <span className="kv-val mono">
                      224.0.0.251:5353 / [ff02::fb]:5353 (UDP)
                    </span>
                  </div>
                  <div className="kv-row">
                    <span className="kv-key">WebRTC .local 信号</span>
                    <span className="kv-val">
                      {report.webrtc.mdnsExposed
                        ? `已生成 ${report.webrtc.mdnsHostnames.length} 个 .local 候选`
                        : "未触发 .local 候选"}
                    </span>
                  </div>
                </div>

                <div className="callout-box">
                  <strong>风控原理：</strong>
                  Anthropic 近期客户端会向局域网发送 mDNS 组播查询（UDP 5353）并统计响应邻居数量，用于识别云手机群控、机房同网段多开等异常拓扑。
                  普通家庭宽带/独立路由器通常风险较低；若处于公司大内网、共享 Wi-Fi 或云服务器桥接网络，建议在路由器开启 <strong>AP/客户端隔离</strong> 或使用下方命令排查/限制 UDP 5353。
                </div>

                <CopyCommand
                  label="Linux 防火墙临时阻断本机 mDNS 组播外发（按需）"
                  command="sudo iptables -A OUTPUT -d 224.0.0.251 -p udp --dport 5353 -j DROP"
                />
              </article>
            </div>
          </section>

          {/* Local Network Self-Check & Commands */}
          <LocalCommandsPanel selfCheck={selfCheck} onChange={setSelfCheck} />

          {/* Pure Device-Local Boundary Section */}
          <DeviceBoundarySection />
        </>
      ) : null}

      <footer className="site-footer">
        <span>
          Anthropic / Claude 代理与风控流量检测工具 · 所有检测均实时运行，不记录个人隐私数据
        </span>
        <span>支持 Vercel 一键部署 · Next.js App Router</span>
      </footer>
    </main>
  );
}
