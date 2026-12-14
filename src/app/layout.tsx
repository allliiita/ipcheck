import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import "./globals.css";

const geistSans = Geist({
  variable: "--font-geist-sans",
  subsets: ["latin"],
});

const geistMono = Geist_Mono({
  variable: "--font-geist-mono",
  subsets: ["latin"],
});

export const metadata: Metadata = {
  title: "Anthropic / Claude 代理与风控流量检测工具",
  description:
    "针对 Anthropic/Claude 近期风控升级的多跳代理检测工具：检查公网 IPv4/IPv6、AWS 出口归属、DNS 泄露、WebRTC 泄露、HTTP 代理头、浏览器指纹、tun0/Fake-IP 与 mDNS 组播风险。",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="zh-CN" className={`${geistSans.variable} ${geistMono.variable}`}>
      <body>{children}</body>
    </html>
  );
}
