import { NextRequest, NextResponse } from "next/server";
import {
  detectCloudProvider,
  getAnthropicRegionStatus,
  isPrivateOrReservedIp,
} from "@/lib/geo-rules";
import type { IpGeoInfo } from "@/types/audit";


function parseAsnNumber(asnStr: string | number | null | undefined): number | null {
  if (typeof asnStr === "number" && Number.isFinite(asnStr)) return asnStr;
  if (typeof asnStr !== "string") return null;
  const match = asnStr.match(/(\d+)/);
  return match ? Number(match[1]) : null;
}

async function fetchJsonWithTimeout(url: string, timeoutMs = 4500) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      signal: controller.signal,
      cache: "no-store",
      headers: {
        Accept: "application/json",
        "User-Agent": "ipcheck-audit/1.0",
      },
    });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function lookupIpGeo(ip: string): Promise<IpGeoInfo> {
  if (isPrivateOrReservedIp(ip)) {
    return {
      ip,
      valid: true,
      isPrivate: true,
      country: null,
      countryCode: null,
      region: null,
      city: null,
      timezone: null,
      isp: "Private / Local Network",
      org: "RFC1918 / Local",
      asn: null,
      asnNumber: null,
      isHosting: false,
      isProxy: false,
      isMobile: false,
      isAws: false,
      cloudProvider: null,
      anthropicRegionStatus: "unknown",
      source: "local-check",
    };
  }

  // Run ipwho.is (HTTPS) and ip-api.com (provides hosting/proxy/mobile flags) in parallel
  const encodedIp = encodeURIComponent(ip);
  const [ipWho, ipApi] = await Promise.all([
    fetchJsonWithTimeout(`https://ipwho.is/${encodedIp}`),
    fetchJsonWithTimeout(
      `http://ip-api.com/json/${encodedIp}?fields=status,message,country,countryCode,region,regionName,city,timezone,isp,org,as,hosting,proxy,mobile,query`
    ),
  ]);

  const ipWhoOk = ipWho && ipWho.success === true;
  const ipApiOk = ipApi && ipApi.status === "success";

  if (ipWhoOk || ipApiOk) {
    const country = ipApiOk ? ipApi.country : ipWho.country ?? null;
    const countryCode = ipApiOk ? ipApi.countryCode : ipWho.country_code ?? null;
    const region = ipApiOk ? ipApi.regionName : ipWho.region ?? null;
    const city = ipApiOk ? ipApi.city : ipWho.city ?? null;
    const timezone = ipApiOk
      ? ipApi.timezone
      : ipWho.timezone?.id ?? null;
    const isp = ipApiOk ? ipApi.isp : ipWho.connection?.isp ?? null;
    const org = ipApiOk ? ipApi.org : ipWho.connection?.org ?? null;
    const asnRaw = ipApiOk
      ? ipApi.as
      : ipWho.connection?.asn
        ? `AS${ipWho.connection.asn}`
        : null;
    const asnNumber = parseAsnNumber(
      ipApiOk ? ipApi.as : ipWho.connection?.asn
    );

    const cloud = detectCloudProvider(asnNumber, org, isp);
    const isHosting = Boolean(
      (ipApiOk && ipApi.hosting) || cloud.isDatacenterLikely
    );
    const isProxy = Boolean(ipApiOk && ipApi.proxy);
    const isMobile = Boolean(ipApiOk && ipApi.mobile);

    return {
      ip,
      valid: true,
      country,
      countryCode,
      region,
      city,
      timezone,
      isp,
      org,
      asn: asnRaw,
      asnNumber,
      isHosting,
      isProxy,
      isMobile,
      isAws: cloud.isAws,
      cloudProvider: cloud.cloudProvider,
      anthropicRegionStatus: getAnthropicRegionStatus(countryCode),
      source: ipApiOk && ipWhoOk ? "ip-api + ipwho.is" : ipApiOk ? "ip-api" : "ipwho.is",
    };
  }

  // Fallback to ipapi.co
  const ipapiCo = await fetchJsonWithTimeout(`https://ipapi.co/${encodedIp}/json/`);
  if (ipapiCo && !ipapiCo.error) {
    const asnNumber = parseAsnNumber(ipapiCo.asn);
    const cloud = detectCloudProvider(asnNumber, ipapiCo.org ?? null, null);
    return {
      ip,
      valid: true,
      country: ipapiCo.country_name ?? null,
      countryCode: ipapiCo.country_code ?? null,
      region: ipapiCo.region ?? null,
      city: ipapiCo.city ?? null,
      timezone: ipapiCo.timezone ?? null,
      isp: ipapiCo.org ?? null,
      org: ipapiCo.org ?? null,
      asn: ipapiCo.asn ?? null,
      asnNumber,
      isHosting: cloud.isDatacenterLikely,
      isProxy: false,
      isMobile: false,
      isAws: cloud.isAws,
      cloudProvider: cloud.cloudProvider,
      anthropicRegionStatus: getAnthropicRegionStatus(ipapiCo.country_code ?? null),
      source: "ipapi.co",
    };
  }

  return {
    ip,
    valid: false,
    country: null,
    countryCode: null,
    region: null,
    city: null,
    timezone: null,
    isp: null,
    org: null,
    asn: null,
    asnNumber: null,
    isHosting: false,
    isProxy: false,
    isMobile: false,
    isAws: false,
    cloudProvider: null,
    anthropicRegionStatus: "unknown",
    source: "unavailable",
  };
}

export async function GET(request: NextRequest) {
  const queryIp = request.nextUrl.searchParams.get("ip")?.trim();
  const xff = request.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
  const targetIp = queryIp || xff || request.headers.get("x-real-ip") || "";

  if (!targetIp || !/^[0-9a-fA-F:.]{3,45}$/.test(targetIp)) {
    return NextResponse.json(
      { error: "Invalid or missing IP address" },
      { status: 400 }
    );
  }

  const geo = await lookupIpGeo(targetIp);
  return NextResponse.json(geo, {
    headers: {
      "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
    },
  });
}
