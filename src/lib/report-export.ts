import type { AuditReport, RiskLevel } from "@/types/audit";

const GRADE_LABEL: Record<RiskLevel, string> = {
  low: "低风险 (Low)",
  medium: "中风险 (Medium)",
  high: "高风险 (High)",
  critical: "极高风险 (Critical)",
};

export function formatReportAsMarkdown(report: AuditReport): string {
  const lines: string[] = [];
  const geo4 = report.publicIp.ipv4Geo;
  const geo6 = report.publicIp.ipv6Geo;

  lines.push("# Anthropic / Claude 代理与风控检测报告");
  lines.push("");
  lines.push(`- **检测时间**: ${new Date(report.timestamp).toLocaleString("zh-CN")}`);
  lines.push(`- **综合风险评分**: ${report.score} / 100 — ${GRADE_LABEL[report.grade]}`);
  if (report.expectedConfig.expectedIpv4) {
    lines.push(
      `- **预期 AWS 出口 IPv4**: \`${report.expectedConfig.expectedIpv4}\` (${
        report.publicIp.matchesExpectedIpv4 === true
          ? "一致"
          : report.publicIp.matchesExpectedIpv4 === false
            ? "不一致!"
            : "未比对"
      })`
    );
  }
  lines.push("");

  lines.push("## 1. 出口 IP 与归属地（国家/区域级位置推断不可关闭）");
  lines.push(
    `- **公网 IPv4**: \`${report.publicIp.ipv4 ?? "未检测到"}\`${
      geo4
        ? ` | ${geo4.country ?? "-"} (${geo4.countryCode ?? "-"}) ${geo4.region ?? ""} ${geo4.city ?? ""} | ${geo4.asn ?? "-"} ${geo4.org ?? ""} | AWS=${geo4.isAws ? "是" : "否"} Hosting=${geo4.isHosting ? "是" : "否"}`
        : ""
    }`
  );
  lines.push(
    `- **公网 IPv6**: \`${report.publicIp.ipv6 ?? "未检测到"}\`${
      geo6
        ? ` | ${geo6.country ?? "-"} (${geo6.countryCode ?? "-"}) | ${geo6.asn ?? "-"}`
        : ""
    }`
  );
  lines.push(
    `- **IPv6 泄露疑似**: ${report.publicIp.ipv6LeakSuspected ? "是（高危）" : "否"}`
  );
  lines.push("");

  lines.push("## 2. DNS 泄露检测");
  lines.push(`- **状态**: ${report.dnsLeak.status}`);
  lines.push(`- **结论**: ${report.dnsLeak.summary}`);
  if (report.dnsLeak.resolvers.length > 0) {
    lines.push("- **检测到的递归 DNS 出口**:");
    for (const r of report.dnsLeak.resolvers) {
      lines.push(`  - \`${r.ip}\` — ${r.geo}`);
    }
  }
  if (report.dnsLeak.ednsClientSubnet) {
    lines.push(
      `- **EDNS Client Subnet**: \`${report.dnsLeak.ednsClientSubnet.ip}\` (${report.dnsLeak.ednsClientSubnet.geo})`
    );
  }
  lines.push("");

  lines.push("## 3. WebRTC 泄露检测");
  lines.push(`- **泄露判定**: ${report.webrtc.leakDetected ? "存在公网 IP 泄露!" : "未发现公网 IP 泄露"}`);
  lines.push(`- **WebRTC 公网 IPv4**: ${report.webrtc.publicIpv4s.join(", ") || "无"}`);
  lines.push(`- **WebRTC 公网 IPv6**: ${report.webrtc.publicIpv6s.join(", ") || "无"}`);
  lines.push(`- **内网 IP**: ${report.webrtc.localIps.join(", ") || "无"}`);
  lines.push(`- **mDNS (.local)**: ${report.webrtc.mdnsHostnames.join(", ") || "无"}`);
  lines.push("");

  lines.push("## 4. HTTP 代理特征头");
  if (
    report.serverInspect &&
    report.serverInspect.proxyHeaderFindings.length > 0
  ) {
    for (const h of report.serverInspect.proxyHeaderFindings) {
      lines.push(`- \`${h.name}\`: \`${h.value}\` — ${h.reason}`);
    }
  } else {
    lines.push("- 未检测到 Via / Forwarded / Proxy-Connection / 多跳 X-Forwarded-For 等代理泄露头");
  }
  lines.push("");

  lines.push("## 5. 浏览器指纹简要关联项");
  lines.push(`- **语言**: ${report.fingerprint.language} (Accept-Language: ${report.fingerprint.acceptLanguage ?? "-"})`);
  lines.push(`- **时区**: ${report.fingerprint.timezone} (UTC${report.fingerprint.timezoneOffsetMinutes <= 0 ? "+" : "-"}${Math.abs(report.fingerprint.timezoneOffsetMinutes / 60)})`);
  lines.push(`- **分辨率**: ${report.fingerprint.screenResolution} @${report.fingerprint.devicePixelRatio}x`);
  lines.push(`- **平台 / WebGL**: ${report.fingerprint.platform} / ${report.fingerprint.webglRenderer ?? "-"}`);
  if (report.fingerprint.anomalies.length > 0) {
    for (const a of report.fingerprint.anomalies) {
      lines.push(`- **异常提示**: ${a}`);
    }
  }
  lines.push("");

  lines.push("## 6. 风险扣分明细");
  if (report.riskFactors.length === 0) {
    lines.push("- 未命中高风险项");
  } else {
    for (const f of report.riskFactors) {
      lines.push(`- [+${f.points}分][${f.severity.toUpperCase()}] **${f.title}**: ${f.description}`);
    }
  }
  lines.push("");

  lines.push("## 7. 修复建议（按优先级）");
  for (const r of report.remediations) {
    lines.push(`- **[${r.priority}] ${r.title}** (${r.category}): ${r.action}`);
    if (r.command) {
      lines.push(`  - 参考命令: \`${r.command}\``);
    }
  }
  lines.push("");

  lines.push("## 8. 本工具无法覆盖的纯设备本地检测项（Android / 硬件层）");
  lines.push(
    "- WAPI、Widevine 硬件 ID、已安装输入法、SIM 卡归属与状态、IMEI TAC、AppSetId、硬件证明（Play Integrity / Key Attestation）等均属于客户端本地采集项，无法通过纯流量或网页工具检测与规避，需在设备层面处理或优先使用桌面 Web 访问。"
  );

  return lines.join("\n");
}
