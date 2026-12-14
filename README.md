# Anthropic / Claude 代理与风控流量检测工具

[![Deploy with Vercel](https://vercel.com/button)](https://vercel.com/new/clone?repository-url=https%3A%2F%2Fgithub.com%2Fallliiita%2Fipcheck)

面向多跳代理（如双跳 AWS EC2）环境的 Web 端流量与代理风控诊断工具，重点覆盖近期 Anthropic/Claude 强化的风控检测项。

## 检测项覆盖

1. **公网 IPv4 / IPv6 与位置推断风险**：实时对比预期第二跳 AWS 出口 IP，检测 IPv6 旁路泄露、云机房 ASN（如 AWS `AS16509` / `AS14618`）以及 Anthropic 国家/区域级位置推断风险（不可关闭）。
2. **DNS 泄露（系统与浏览器）**：探测递归 DNS 出口归属、EDNS Client Subnet (ECS) 与 DoH 连通性，识别跨区 DNS 泄露。
3. **WebRTC 泄露**：通过 STUN ICE 候选探针检测 UDP 是否绕过代理暴露真实公网 IP，并识别内网 IP 与 `.local` mDNS 候选。
4. **HTTP 代理特征头**：服务端 `/api/inspect` 实时核验 `Via`、`Forwarded`、`Proxy-Connection`、多跳 `X-Forwarded-For` 等代理头残留。
5. **浏览器指纹简要关联项**：检查语言、`Accept-Language`、时区与出口区域一致性、分辨率、WebGL 渲染器与 `webdriver` 标记。
6. **本地网络特征自查与命令集**：针对 `tun0` / `utun` 虚拟网卡、Fake-IP (`198.18.0.0/15`)、全流量接管路由表、Android `LinkProperties` 提供 macOS / Linux / Windows / Android 诊断命令与实时交互评分。
7. **mDNS 组播风险提示 (`224.0.0.251:5353`)**：说明局域网同网段邻居计数风控原理与隔离/阻断建议。
8. **综合风险评分 + 优先级修复建议 (P0 / P1 / P2)**：支持一键复制 Markdown / JSON 报告与反复检测。
9. **检测边界说明**：明确列出纯设备本地检测项（WAPI、Widevine 硬件 ID、输入法、SIM 卡、IMEI TAC、AppSetId、硬件证明），提示需设备层处理。

## 本地运行

```bash
npm install
npm run dev
```

访问 `http://localhost:3000` 即可使用。
