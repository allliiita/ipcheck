import { NextRequest, NextResponse } from "next/server";
import { detectIpVersion } from "@/lib/geo-rules";
import type { ProxyHeaderFinding, ServerInspectResult } from "@/types/audit";


const PROXY_HEADER_RULES: Array<{
  header: string;
  severity: "high" | "medium" | "low";
  reason: string;
}> = [
  {
    header: "via",
    severity: "high",
    reason: "显式暴露中间代理节点（HTTP Via 头），常见于未配置透明/匿名转发的 HTTP 代理或 Squid/Nginx 代理链",
  },
  {
    header: "forwarded",
    severity: "high",
    reason: "RFC 7239 Forwarded 头暴露了客户端或跳板机原始地址信息",
  },
  {
    header: "proxy-connection",
    severity: "high",
    reason: "非标准 Proxy-Connection 头通常仅由显式 HTTP 代理客户端发送",
  },
  {
    header: "proxy-authorization",
    severity: "high",
    reason: "检测到代理鉴权头残留，极易暴露代理链路",
  },
  {
    header: "x-proxy-id",
    severity: "high",
    reason: "暴露上游代理节点标识符",
  },
  {
    header: "client-ip",
    severity: "medium",
    reason: "上游代理注入了 Client-IP 头，可能泄露跳板前真实地址",
  },
  {
    header: "x-client-ip",
    severity: "medium",
    reason: "上游代理注入了 X-Client-IP 头，可能泄露客户端真实 IP",
  },
  {
    header: "true-client-ip",
    severity: "medium",
    reason: "上游节点注入了 True-Client-IP，可能关联真实出口",
  },
  {
    header: "x-originating-ip",
    severity: "medium",
    reason: "上游代理注入了 X-Originating-IP",
  },
];

function decodeHeaderValue(val: string | null): string | null {
  if (!val) return null;
  try {
    return decodeURIComponent(val);
  } catch {
    return val;
  }
}

export async function GET(request: NextRequest) {
  const headersObj: Record<string, string> = {};
  request.headers.forEach((value, key) => {
    // Avoid echoing sensitive cookies or auth tokens back in diagnostics
    if (key.toLowerCase() === "cookie" || key.toLowerCase() === "authorization") {
      headersObj[key.toLowerCase()] = "[redacted]";
      return;
    }
    headersObj[key.toLowerCase()] = value;
  });

  const xffRaw = request.headers.get("x-forwarded-for") ?? "";
  const forwardedChain = xffRaw
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const clientIp =
    forwardedChain[0] ||
    request.headers.get("x-real-ip") ||
    request.headers.get("cf-connecting-ip") ||
    "unknown";

  const proxyHeaderFindings: ProxyHeaderFinding[] = [];

  const hostHeader = (request.headers.get("host") ?? "").toLowerCase();

  for (const rule of PROXY_HEADER_RULES) {
    const val = request.headers.get(rule.header);
    if (!val) continue;

    // Vercel's own Edge Router injects a signed RFC 7239 Forwarded header
    // (e.g. "for=1.2.3.4;host=xxx.vercel.app;proto=https;sig=...;exp=...").
    // Do not flag Vercel's single-hop platform header as an upstream proxy leak.
    if (rule.header === "forwarded") {
      const forMatches = Array.from(val.matchAll(/for=([^;,\s]+)/gi)).map((m) =>
        m[1].replace(/^"|"$/g, "")
      );
      const isVercelSigned =
        /sig=/i.test(val) &&
        /exp=\d+/i.test(val) &&
        (!hostHeader || val.toLowerCase().includes(`host=${hostHeader}`));
      if (isVercelSigned && forMatches.length <= 1) {
        continue;
      }
    }

    proxyHeaderFindings.push({
      name: rule.header,
      value: val,
      severity: rule.severity,
      reason: rule.reason,
    });
  }

  // On Vercel, a clean direct request typically has a single IP in x-forwarded-for.
  // More than 1 distinct IP indicates an upstream HTTP proxy appended to X-Forwarded-For.
  const uniqueChain = Array.from(new Set(forwardedChain));
  if (uniqueChain.length > 1) {
    proxyHeaderFindings.push({
      name: "x-forwarded-for",
      value: xffRaw,
      severity: "high",
      reason: `检测到多跳 X-Forwarded-For 链（${uniqueChain.length} 个不同 IP），上游 HTTP 代理可能泄露了前序跳板机或真实客户端 IP`,
    });
  }

  const payload: ServerInspectResult = {
    clientIp,
    ipVersion: detectIpVersion(clientIp),
    forwardedChain: uniqueChain,
    proxyHeaderFindings,
    allHeaders: headersObj,
    vercelGeo: {
      country: request.headers.get("x-vercel-ip-country"),
      countryRegion: request.headers.get("x-vercel-ip-country-region"),
      city: decodeHeaderValue(request.headers.get("x-vercel-ip-city")),
      timezone: request.headers.get("x-vercel-ip-timezone"),
      asNumber: request.headers.get("x-vercel-ip-as-number"),
      latitude: request.headers.get("x-vercel-ip-latitude"),
      longitude: request.headers.get("x-vercel-ip-longitude"),
    },
    acceptLanguage: request.headers.get("accept-language"),
    userAgent: request.headers.get("user-agent"),
    timestamp: new Date().toISOString(),
  };

  return NextResponse.json(payload, {
    headers: {
      "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    },
  });
}
