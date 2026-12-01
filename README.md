# sec-skills

一套本地维护的攻防技术手册，79 个技能包。每个技能是一份能直接用的方法论：检测 → 验证 → 利用路径 → 绕过 → 留痕与反制，按真实系统写，不绑定任何靶机或演示环境。

## 安装

技能包遵循通用 skill 目录约定（`SKILL.md` + YAML frontmatter），落到 `~/.workbuddy/skills/` 下即可被识别。

Windows：

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```

Linux / macOS：

```bash
./install.sh
```

手动安装就是把 `skills/<名字>/` 整个目录复制到 `~/.workbuddy/skills/`。安装脚本遇到同名目录会先重命名备份成 `<名字>.bak-<时间戳>`，不覆盖旧数据。

## 目录

### Web / API（22）

| 技能 | 内容 |
|---|---|
| sqli | SQL 注入：报错/联合/盲注/带外/二阶，NoSQL 与 GraphQL 注入，WAF 绕过，分库利用 |
| xss | XSS：存储/反射/DOM/盲打，polyglot，CSP 绕过，DOM clobbering，mXSS |
| ssrf | SSRF：内网探测、云元数据、协议走私、DNS rebinding、gopher 打内网服务 |
| ssti | 模板注入：引擎指纹、沙箱逃逸、RCE 链 |
| xxe | XXE：文件读取、OOB 外带、SSRF 组合、盲打 |
| idor | 越权：水平/垂直、ID 枚举、批量越权、对象引用预测 |
| rce | 命令注入与代码执行：分隔符、盲打、回连、绕过过滤 |
| file-upload | 文件上传：类型绕过、内容检测对抗、解析漏洞、竞争上传 |
| jwt | JWT：算法混淆、kid 注入、密钥爆破、伪造与重放 |
| oauth | OAuth/OIDC：redirect_uri 绕过、state 缺失、token 泄露、账号接管 |
| graphql | GraphQL：introspection、字段建议、批量查询、深度攻击 |
| open-redirect | 开放重定向：白名单绕过、参数污染、凭据泄露链 |
| parameter-pollution | 参数污染：HPP、重复参数、框架解析差异 |
| request-smuggling | 请求走私：CL/TE、TE/CL、HTTP/2 降级、前端后端差异 |
| business-logic | 业务逻辑：改价、负数、并发核销、状态跳跃、精度尾差 |
| race-condition | 竞争条件：单包多请求、TOCTOU、限流绕过 |
| toctou | TOCTOU：文件/权限/符号链接竞争 |
| api-abuse | API 滥用：批量注册、接口枚举、限流绕过、密钥泄露 |
| api-security | API 安全：gRPC/WebSocket、鉴权模型、版本回退 |
| waf-bypass | WAF 绕过：编码、分块、协议特性、规则指纹 |
| deserialization | 反序列化：Java/PHP/.NET/Python 链、gadget 构造 |
| vuln-classes | 漏洞分类总览：按 CWE/ATT&CK 索引常见类型 |

### 系统 / 提权 / 后渗透（16）

| 技能 | 内容 |
|---|---|
| windows-privesc | Windows 提权：令牌、服务、注册表、计划任务、AlwaysInstallElevated |
| linux-privesc | Linux 提权：SUID、sudo 滥用、capabilities、cron、内核 |
| windows-boundaries | Windows 安全边界：完整性级别、AppContainer、隔离 |
| windows-mitigations | Windows 缓解机制：ASLR/CFG/CET/ACG 与其绕过思路 |
| mitigations | 通用缓解与绕过对照 |
| persistence | 持久化：服务、计划任务、WMI、注册表、COM 劫持 |
| edr-evasion | EDR 规避：调用栈、ETW、AMSI、内存扫描对抗 |
| anti-forensics | 反取证：日志、USN、Prefetch、ShimCache、时间戳 |
| lateral-movement | 横向移动：SMB/WinRM/WMI/PsExec/票据 |
| active-directory | AD 攻防：Kerberos、ACL、委派、证书服务、域提权 |
| netexec | 批量横向工具链与协议封装 |
| keylogger-arch | 键盘记录架构：钩子、原始输入、无文件形态 |
| data-exfiltration | 数据外带：隐蔽信道、分片、DNS/ICMP 隧道 |
| initial-access | 初始访问：边界突破、暴露面、钓鱼落地 |
| c2-frameworks | C2 框架：信道、心跳、任务队列、隐蔽性 |
| advanced-redteam | 高级红队：行动规划、OPSEC、基础设施隔离 |

### 网络 / 无线 / 射频（16）

| 技能 | 内容 |
|---|---|
| network-attacks | 网络层攻击：ARP/DNS/中间人/嗅探 |
| tls-attacks | TLS 攻击：降级、证书、会话、实现缺陷 |
| wifi | Wi-Fi 总览：侦察 → 握手 → 破解 |
| wifi-recon | 无线侦察：扫描、隐藏 SSID、客户端探测 |
| wpa2-psk | WPA2-PSK：四次握手捕获与离线破解 |
| wpa3-sae | WPA3-SAE：降级攻击、侧信道 |
| wpa-enterprise | WPA-Enterprise：EAP 类型、证书绕过、凭据捕获 |
| wps | WPS：PIN 暴力、Pixie Dust |
| evil-twin | 邪恶双胞胎：伪造 AP、强制门户、凭据收割 |
| deauth-disassoc | 解除认证/关联攻击与防护对抗 |
| krack-fragattacks | KRACK / FragAttacks：帧聚合与重放 |
| bluetooth-ble | BLE：嗅探、GATT 枚举、配对绕过 |
| bluetooth-classic | 经典蓝牙：配对、SPP、BlueBorne 类缺陷 |
| z-wave | Z-Wave：配对模式、帧注入、降级 |
| zigbee-thread-matter | Zigbee/Thread/Matter：密钥、入网、注入 |
| lorawan-sub-ghz | LoRaWAN 与 sub-GHz：帧结构、重放、密钥推导 |

### 云 / 供应链（7）

| 技能 | 内容 |
|---|---|
| cloud | 云安全：IAM 提权、元数据、存储桶、跨账号 |
| k8s-attacks | K8s 攻击：RBAC、ServiceAccount、逃逸到节点 |
| container-escape | 容器逃逸：特权、挂载、内核、运行时缺陷 |
| cicd-pipeline | CI/CD 流水线攻击：构建投毒、凭据外带 |
| cicd-secrets | CI/CD 密钥泄露：环境变量、日志、制品 |
| supply-chain | 供应链：依赖投毒、构建产物、签名校验 |
| dependency-confusion | 依赖混淆：命名空间抢占、版本劫持 |

### 二进制 / 漏洞研究（9）

| 技能 | 内容 |
|---|---|
| basic-exploitation | 基础利用：栈/堆、格式化字符串、ROP |
| exploit-development | 漏洞开发：从崩溃到稳定利用的完整流程 |
| exploit-dev-course | 漏洞开发系统课：分阶段练习路径 |
| shellcode | Shellcode：编码、加载、免杀形态 |
| crash-analysis | 崩溃分析：转储、回溯、根因定位 |
| fuzzing | 模糊测试：语料、变异、覆盖率反馈 |
| fuzzing-course | 模糊测试系统课 |
| bug-identification | 缺陷识别：静态/动态、模式匹配 |
| crypto-attacks | 密码学攻击：填充预言、nonce 重用、实现缺陷 |

### 社工 / 情报 / 流程（9）

| 技能 | 内容 |
|---|---|
| phishing | 钓鱼：落地页、投递、凭据收割、绕过检测 |
| social-engineering | 社工：pretext、话术、多渠道接触 |
| osint | 开源情报：资产、人员、泄露数据 |
| osint-methodology | 情报方法论：目标建模、采集、验证 |
| reporting | 报告：漏洞描述、复现步骤、修复建议 |
| fast-checking | 快速核查：低噪声初筛流程 |
| ai-security | AI 安全：提示注入、越权调用、数据泄露 |
| iot | IoT：固件、协议、默认凭据、设备链 |
| mobile | 移动端：Android/iOS 静态动态、加固对抗 |

## 结构

```
sec-skills/
├── skills/<name>/SKILL.md    79 个技能包
├── install.ps1               Windows 安装
├── install.sh                Linux/macOS 安装
├── LICENSE                   MIT
└── README.md
```

每个 `SKILL.md` 结构统一：frontmatter（name/description/version/license）+ 方法论正文（工作流、检测、利用、绕过、留痕、反制）。

## 许可

MIT，见 LICENSE。
