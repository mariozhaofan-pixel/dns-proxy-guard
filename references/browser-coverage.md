# 逐个浏览器和宿主验收

## 先列清单

1. 仅在目标设备和已授权的用户范围内操作。维护技能时不启动应用或改变网络。实测会让检测服务看到当前出口，遵守用户对外联、改配置和重启的限制。
2. 在技能根目录运行 `python scripts/browser_inventory.py` 获取候选。用系统应用列表、浏览器选择器和用户已知的便携版、其他发行通道、内置网页入口补漏。脚本无结果或平台不支持时仍手动清点。未发现、确认未安装、无法检查分开记。不要为了凑齐名单安装软件。
3. 每台设备按「产品或宿主及版本 × 入口 × 已授权配置编号 × 普通或隐私窗口」逐行登记。逐个检查现有配置，隐私窗口另开测试，核实扩展在该模式下是否实际生效。受管、锁定或无法操控的行保留原因。临时配置仅供对照。只用新测试页，不读取或复制会话、历史、Cookie、密钥、聊天及账号资料。

## 确认页面在哪里运行

| 目标 | 核对要点 |
| --- | --- |
| Chrome / Edge | 分别核实安全 DNS、实际生效的管理策略、代理扩展及例外。[Chrome 自动模式](https://support.google.com/chrome/answer/10468685?co=GENIE.Platform%3DDesktop&hl=en)可能回退到明文解析。[Edge DoH 策略](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-browser-policies/dnsoverhttpsmode)区分允许和禁止不安全回退。 |
| 夸克及其他浏览器 | 用该版本实际提供的代理、安全 DNS、加速和隐私设置逐项核对。即使同内核也不套用 Chrome 策略、注册表键或扩展。Firefox 另查连接设置及 [DoH 保护级别与例外](https://support.mozilla.org/en-US/kb/dns-over-https)。 |
| Safari | 在实际安装设备上核对当前网络、系统代理、VPN 和 [iCloud 专用代理](https://support.apple.com/en-us/102602)。中继可能改变可见出口，需按约定的路径判断，保留原有隐私保护。另一台设备单列。 |
| Codex、Claude 及其他宿主 | 在各自可用的内置浏览器或网页面板直接打开检测页，观察最终承载窗口。跳外部只计实际接收的浏览器。没有可导航入口、仅预览或仅登录页时注明限制，不假定有地址栏，不代发消息、不改登录跳转。远程抓取、原生 API、CLI 和后台同步各有网络路径，均不能与内置页面互证。 |
| 嵌入组件 | 依据宿主文档和现场证据辨认 [WebView2 用户数据隔离](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/user-data-folder)、[Electron 会话分区及代理](https://www.electronjs.org/docs/latest/api/session)或系统 WebView。按宿主和实际入口分别测，组件存在无法证明宿主使用它。不要修改共享运行时或假设继承桌面浏览器设置。 |

## WebView2 共享层只处理一次

1. 按实际使用的系统代理、TUN、DNS 和 UDP 出站路径分组。先选一个可导航的宿主建立基线，再对照其他宿主。若同一共享层存在绕行，备份后在该层修复一次，保留原有业务分流。无需逐个应用重复写入同样的设置。
2. [Edge 浏览器策略与 WebView2 策略分离](https://learn.microsoft.com/en-us/deployedge/webview2-enterprise)。[部分加载器策略](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-webview-policies)可用 `*` 匹配全部应用，例如运行时目录和通道选择。通配符只决定对应策略的作用范围，不能据此推断存在通用 DNS 或 UDP 开关。遵守[微软的生产环境限制](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/webview-features-flags)，不全局注入实验性浏览器参数。
3. 每个宿主重开后按下节复核。仅个别宿主仍失败时，再核对该应用的代理覆盖、独立解析、例外和实际网络进程，局部处理。共用运行时只记一次组件信息，验收结果仍按入口分列。

## 每行都用同一方法复核

1. 记录时间、网络、节点和预期直连例外。在该行真实窗口打开 [Net.Coffee Claude 页](https://ip.net.coffee/claude/)，按[验收标准](acceptance.md)等本轮完成。DNS 明确无泄露且 WebRTC 明确已禁用或无泄露才记页面双项通过。无权限、无工具、空白、超时或结果缺失均记未完成。
2. 对照同一时段的新查询、连接链和实际出口，分别检查 IPv4、IPv6。用获准的普通站点交叉检查代理自动配置（PAC）、绕过列表、应用代理和 TUN 规则。查[浏览器独立 DoH、系统解析和回退](dns-routing.md)是否按约定出站。加密、解析器属地或网页出口本身都不足以证明 DNS 路径。
3. 按 [WebRTC 排查](webrtc.md)核查 ICE 候选和非代理 UDP，关联可用的 STUN 对照与实际路由。无候选、缺 STUN 响应不能证明禁用或无泄露。页面明确禁用也不能证明独立 UDP 受保护。缺少 IPv6 路径、独立探测或链路证据逐项记未验证。实测绕行即列失败，即使页面显示通过。

## 按证据修复并回滚

- 只改已授权且已定位的层，先私下保存相关原值。单行异常优先缩小过宽的代理例外，或让独立 DoH 走已验证的代理路径。多行同因再查共享代理、DNS、UDP 和 IPv6 路由，按[配置落地](mihomo-recipes.md)隔离验证。保留必要直连及受管限制。
- 已证实 ICE 直出时优先修复 UDP 路径。若版本支持且用户接受通话影响，可局部限制非代理 UDP。Chrome 的 [disable_non_proxied_udp](https://developer.chrome.com/docs/extensions/reference/api/privacy) 是扩展 API 选项，不能当作通用界面开关。不要全局禁用 UDP、IPv6 或 WebRTC，不拦检测脚本、屏蔽 STUN、篡改页面或只给检测域名加规则。
- 每次只改一项，复测原行和所有受影响行。确认无未保存工作且允许重启后，正常退出并重开对应浏览器或整个宿主，用原配置新窗口重测，兼查正常浏览和需要的通话功能。不能安全重开则注明持久性未验证。若断网、功能退化或无效，逆序恢复本次改动，重开并复核基线，不强杀进程或清除用户数据。

逐行交付脱敏记录，列出目标、时间、网络与节点、DNS、WebRTC、IPv4/IPv6、独立 UDP、重开结果及待验证原因。汇总通过、失败、未完成数和未覆盖范围。切节点时另按[节点切换](node-switch.md)复测，不能把某一行或一次结果扩展到全部应用、配置和未来网络。
