"use client";

import { useState } from "react";
import type { LocalNetworkSelfCheck } from "@/types/audit";
import { CopyCommand } from "./CopyCommand";

type OsKey = "macos" | "linux" | "windows" | "android";

const OS_COMMANDS: Record<
  OsKey,
  Array<{ label: string; command: string }>
> = {
  macos: [
    {
      label: "检查是否存在 utun / tun 虚拟代理网卡",
      command: "ifconfig | grep -E '^(utun|tun|ppp)' -A 3",
    },
    {
      label: "检查是否命中 Fake-IP DNS（若返回 198.18.x.x 则为 Fake-IP）",
      command: "dig +short api.anthropic.com claude.ai",
    },
    {
      label: "检查默认路由与全流量接管特征（是否指向 utun）",
      command: "netstat -rn | head -n 25",
    },
    {
      label: "探测局域网 mDNS (224.0.0.251:5353) 同网段邻居服务数量",
      command: "dns-sd -B _services._dns-sd._udp local.",
    },
  ],
  linux: [
    {
      label: "检查是否存在 tun0 / wg0 / sing-box 等虚拟网卡",
      command: "ip -brief addr show | grep -E 'tun|wg|clash|mihomo|sing'",
    },
    {
      label: "检查是否命中 Fake-IP DNS（198.18.0.0/15）",
      command: "dig +short api.anthropic.com claude.ai",
    },
    {
      label: "检查全流量接管路由表（0.0.0.0/1 + 128.0.0.0/1 或策略路由）",
      command: "ip route show && ip rule show",
    },
    {
      label: "抓包或浏览 mDNS 224.0.0.251:5353 邻居响应",
      command: "sudo tcpdump -n -c 20 -i any udp port 5353",
    },
  ],
  windows: [
    {
      label: "检查 Wintun / Clash / WireGuard 虚拟网卡",
      command:
        "Get-NetAdapter | Where-Object {$_.InterfaceDescription -match 'Wintun|TUN|TAP|WireGuard|VPN'} | Format-Table Name,Status,InterfaceDescription",
    },
    {
      label: "检查 Fake-IP DNS（若返回 198.18.x.x 则说明启用了 Fake-IP）",
      command: "nslookup api.anthropic.com",
    },
    {
      label: "检查默认路由与 0.0.0.0 接管情况",
      command: "route print 0.0.0.0",
    },
    {
      label: "查看本机 UDP 5353 (mDNS) 监听与组播状态",
      command: "netstat -ano -p UDP | findstr :5353",
    },
  ],
  android: [
    {
      label: "通过 ADB 检查 tun0 网卡与 LinkProperties / VPN 标记",
      command:
        "adb shell dumpsys connectivity | grep -E 'NetworkAgentInfo|LinkProperties|tun0|NOT_VPN|TRANSPORTS'",
    },
    {
      label: "检查 Android 路由表与虚拟接口",
      command: "adb shell ip addr show tun0; adb shell ip route show table all | head -n 30",
    },
    {
      label: "检查域名解析是否返回 Fake-IP (198.18.x.x)",
      command: "adb shell ping -c 1 api.anthropic.com",
    },
  ],
};

interface LocalCommandsPanelProps {
  selfCheck: LocalNetworkSelfCheck;
  onChange: (next: LocalNetworkSelfCheck) => void;
}

export function LocalCommandsPanel({
  selfCheck,
  onChange,
}: LocalCommandsPanelProps) {
  const [osTab, setOsTab] = useState<OsKey>("macos");

  const toggle = (key: keyof LocalNetworkSelfCheck) => {
    onChange({
      ...selfCheck,
      [key]: !selfCheck[key],
    });
  };

  return (
    <section className="section-block" aria-labelledby="local-check-heading">
      <div className="section-heading-row">
        <h2 id="local-check-heading" className="section-title">
          本地网络特征自查（tun0 / Fake-IP / 路由表 / LinkProperties / mDNS）
        </h2>
        <span className="section-caption">
          浏览器沙箱无法直接读取系统网卡与路由表；运行下方命令后勾选命中项，将实时计入综合风险评分
        </span>
      </div>

      <div className="panel">
        <div className="checklist-grid">
          <label
            className={`check-toggle ${selfCheck.hasTunInterface ? "checked" : ""}`}
            htmlFor="chk-tun0"
          >
            <input
              id="chk-tun0"
              type="checkbox"
              checked={selfCheck.hasTunInterface}
              onChange={() => toggle("hasTunInterface")}
            />
            <div>
              <div className="check-toggle-title">
                本机存在 tun0 / utun / Wintun 虚拟网卡
              </div>
              <div className="check-toggle-desc">
                客户端/系统级探针可直接枚举虚拟 VPN 网卡（含 Android LinkProperties）
              </div>
            </div>
          </label>

          <label
            className={`check-toggle ${selfCheck.hasFakeIpDns ? "checked" : ""}`}
            htmlFor="chk-fakeip"
          >
            <input
              id="chk-fakeip"
              type="checkbox"
              checked={selfCheck.hasFakeIpDns}
              onChange={() => toggle("hasFakeIpDns")}
            />
            <div>
              <div className="check-toggle-title">
                DNS 返回 198.18.0.0/15 (Fake-IP)
              </div>
              <div className="check-toggle-desc">
                Clash / Mihomo / sing-box 默认 Fake-IP 特征，易被客户端直接识别
              </div>
            </div>
          </label>

          <label
            className={`check-toggle ${selfCheck.hasFullRouteTakeover ? "checked" : ""}`}
            htmlFor="chk-route"
          >
            <input
              id="chk-route"
              type="checkbox"
              checked={selfCheck.hasFullRouteTakeover}
              onChange={() => toggle("hasFullRouteTakeover")}
            />
            <div>
              <div className="check-toggle-title">
                路由表存在全流量接管 (0.0.0.0/1)
              </div>
              <div className="check-toggle-desc">
                默认路由或拆分子网全部指向虚拟代理接口
              </div>
            </div>
          </label>

          <label
            className={`check-toggle ${selfCheck.hasMdnsNeighbors ? "checked" : ""}`}
            htmlFor="chk-mdns"
          >
            <input
              id="chk-mdns"
              type="checkbox"
              checked={selfCheck.hasMdnsNeighbors}
              onChange={() => toggle("hasMdnsNeighbors")}
            />
            <div>
              <div className="check-toggle-title">
                mDNS 224.0.0.251:5353 存在大量同网段邻居
              </div>
              <div className="check-toggle-desc">
                机房/云手机/共享局域网下组播邻居密集，易触发群控风控
              </div>
            </div>
          </label>

          <label
            className={`check-toggle ${selfCheck.isAndroidClient ? "checked" : ""}`}
            htmlFor="chk-android"
          >
            <input
              id="chk-android"
              type="checkbox"
              checked={selfCheck.isAndroidClient}
              onChange={() => toggle("isAndroidClient")}
            />
            <div>
              <div className="check-toggle-title">
                同时使用 Android 官方客户端登录
              </div>
              <div className="check-toggle-desc">
                Android 端会叠加采集 LinkProperties 及多项设备硬件特征
              </div>
            </div>
          </label>
        </div>

        <div className="os-tabs" role="tablist" aria-label="本地诊断命令系统选择">
          {(
            [
              ["macos", "macOS"],
              ["linux", "Linux"],
              ["windows", "Windows (PowerShell)"],
              ["android", "Android (ADB)"],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              role="tab"
              aria-selected={osTab === key}
              className={`os-tab ${osTab === key ? "active" : ""}`}
              onClick={() => setOsTab(key)}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="cmd-list">
          {OS_COMMANDS[osTab].map((item) => (
            <CopyCommand
              key={item.label}
              label={item.label}
              command={item.command}
            />
          ))}
        </div>
      </div>
    </section>
  );
}
