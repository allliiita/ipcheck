export function DeviceBoundarySection() {
  const items = [
    {
      name: "WAPI 无线网络协议支持",
      desc: "中国大陆行货 Android 设备的典型硬件/系统能力标记，客户端通过系统 Wi-Fi API 直接读取，与出口 IP 无关。",
    },
    {
      name: "Widevine DRM 硬件 ID",
      desc: "基于设备 TEE（可信执行环境）生成的硬件级唯一标识（Device Unique ID），重装 App 或更换代理均不会改变，用于跨账号设备关联。",
    },
    {
      name: "已安装输入法列表 (IME)",
      desc: "Android 客户端可枚举已启用的输入法包名（如搜狗、讯飞、百度输入法等），与出口海外 IP 形成强反差信号。",
    },
    {
      name: "SIM 卡与运营商信息 / IMEI TAC",
      desc: "读取 MCC/MNC（如 460-xx）、SIM 卡槽状态及硬件型号前缀（IMEI TAC），直接暴露真实归属地与国行机型特征。",
    },
    {
      name: "Google AppSetId",
      desc: "由 Google Play Services 提供的应用组级设备标识，用于识别同一台物理设备或同一云手机镜像上的多账号行为。",
    },
    {
      name: "硬件证明 (Play Integrity / Key Attestation)",
      desc: "验证 Bootloader 是否解锁、是否 Root、是否为模拟器/云手机或篡改环境。一旦未通过硬件证明，再干净的代理也无法豁免风控。",
    },
  ];

  return (
    <section className="section-block" aria-labelledby="device-boundary-heading">
      <div className="section-heading-row">
        <h2 id="device-boundary-heading" className="section-title">
          检测边界说明：本工具无法覆盖的纯设备本地检测项
        </h2>
        <span className="badge badge-neutral">需设备层面处理</span>
      </div>

      <div className="panel">
        <div className="callout-box warn">
          <strong>重要提示：</strong>
          以下检测项主要存在于 <strong>Anthropic Android 官方客户端</strong> 的本地采集逻辑中。
          任何纯 Web 网页工具或网络流量/代理层检测<strong>都无法读取、验证或绕过</strong>这些字段。
          如果你的目标是使用双跳 AWS EC2 稳定访问 Claude，建议<strong>优先使用桌面浏览器（Web 端）或 API</strong>；若必须使用移动客户端，必须在设备硬件与系统环境层面单独处理。
        </div>

        <div className="boundary-grid">
          {items.map((item) => (
            <div key={item.name} className="boundary-item">
              <div className="boundary-item-name">{item.name}</div>
              <p className="boundary-item-desc">{item.desc}</p>
            </div>
          ))}
        </div>
      </div>
    </section>
  );
}
