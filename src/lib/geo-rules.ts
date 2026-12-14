/**
 * Rules for classifying cloud/datacenter ASNs (especially AWS EC2)
 * and Anthropic's regional availability / compliance risk.
 */

export const AWS_ASNS = new Set<number>([
  16509, // Amazon.com, Inc. (primary AWS EC2)
  14618, // Amazon.com, Inc. (US-East legacy / AWS)
  8987,  // Amazon Data Services Ireland
  38895, // Amazon.com, Inc.
  7224,  // Amazon.com, Inc.
  19047, // Amazon
  39111, // Amazon
]);

const CLOUD_PROVIDER_PATTERNS: Array<{ name: string; pattern: RegExp }> = [
  { name: "Amazon AWS", pattern: /\b(amazon|aws|ec2|a100 row)\b/i },
  { name: "Google Cloud", pattern: /\b(google cloud|google llc|gcp)\b/i },
  { name: "Microsoft Azure", pattern: /\b(microsoft|azure)\b/i },
  { name: "DigitalOcean", pattern: /\bdigitalocean\b/i },
  { name: "Vultr / Choopa", pattern: /\b(vultr|choopa|constant company)\b/i },
  { name: "Linode / Akamai", pattern: /\b(linode|akamai)\b/i },
  { name: "Hetzner", pattern: /\bhetzner\b/i },
  { name: "OVHcloud", pattern: /\bovh\b/i },
  { name: "Oracle Cloud", pattern: /\boracle\b/i },
  { name: "Alibaba Cloud", pattern: /\b(alibaba|aliyun)\b/i },
  { name: "Tencent Cloud", pattern: /\btencent\b/i },
  { name: "Cloudflare", pattern: /\bcloudflare\b/i },
  { name: "M247 / Datacenter VPN", pattern: /\b(m247|datacamp|cdn77|packethub|leaseweb)\b/i },
];

/**
 * Countries / territories where Anthropic / Claude services are known to be
 * unsupported or heavily restricted as of 2025-2026.
 * Note: Anthropic enforces country/region-level location inference for
 * security & compliance risk control and users cannot disable it.
 */
export const ANTHROPIC_RESTRICTED_COUNTRIES = new Set<string>([
  "CN", // China
  "HK", // Hong Kong
  "MO", // Macau
  "RU", // Russia
  "BY", // Belarus
  "KP", // North Korea
  "IR", // Iran
  "SY", // Syria
  "CU", // Cuba
  "AF", // Afghanistan
  "VE", // Venezuela (historically restricted / unstable)
]);

export function detectCloudProvider(
  asnNumber: number | null,
  org: string | null,
  isp: string | null
): { isAws: boolean; cloudProvider: string | null; isDatacenterLikely: boolean } {
  const combined = `${org ?? ""} ${isp ?? ""}`;

  if (asnNumber !== null && AWS_ASNS.has(asnNumber)) {
    return {
      isAws: true,
      cloudProvider: "Amazon AWS (EC2/Cloud)",
      isDatacenterLikely: true,
    };
  }

  for (const item of CLOUD_PROVIDER_PATTERNS) {
    if (item.pattern.test(combined)) {
      return {
        isAws: item.name === "Amazon AWS",
        cloudProvider: item.name,
        isDatacenterLikely: true,
      };
    }
  }

  return {
    isAws: false,
    cloudProvider: null,
    isDatacenterLikely: false,
  };
}

export function getAnthropicRegionStatus(
  countryCode: string | null
): "supported" | "restricted" | "unknown" {
  if (!countryCode) return "unknown";
  const upper = countryCode.toUpperCase();
  if (ANTHROPIC_RESTRICTED_COUNTRIES.has(upper)) {
    return "restricted";
  }
  return "supported";
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const trimmed = ip.trim().toLowerCase();
  if (!trimmed) return true;

  // IPv6 loopback / ULA / link-local
  if (
    trimmed === "::1" ||
    trimmed.startsWith("fe80:") ||
    trimmed.startsWith("fc") ||
    trimmed.startsWith("fd") ||
    trimmed.startsWith("::ffff:127.") ||
    trimmed.startsWith("::ffff:10.") ||
    trimmed.startsWith("::ffff:192.168.")
  ) {
    return true;
  }

  const ipv4Match = trimmed.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const a = Number(ipv4Match[1]);
    const b = Number(ipv4Match[2]);
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a === 198 && (b === 18 || b === 19)) return true; // Fake-IP / RFC2544
  }

  return false;
}

export function isFakeIpAddress(ip: string): boolean {
  const m = ip.trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  return a === 198 && (b === 18 || b === 19);
}

export function detectIpVersion(ip: string): "IPv4" | "IPv6" | "unknown" {
  const cleaned = ip.trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(cleaned)) return "IPv4";
  if (cleaned.includes(":")) return "IPv6";
  return "unknown";
}
