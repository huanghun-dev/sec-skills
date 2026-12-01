# sec-skills

两样东西，分开看：

- **`playbooks/`** — 8 份操作手册。每份是一个完整任务链，从起点到交付，命令可直接复制，每步有判定标准，出错有分支。**照着一份做完就是一次真实测试。**
- **`skills/`** — 79 份参考手册。查某个技术点时翻，不是流程。

## 怎么用

拿到目标不知道从哪下手 → 先读 `playbooks/recon-playbook`，产出一份攻击面清单。
清单里有带参数的 URL → 按参数类型分派给 sqli / xss / ssrf playbook。
拿到 shell → `playbooks/windows-privesc-playbook`。

## Playbooks（8）

| 手册 | 什么时候用 | 做完得到什么 |
|---|---|---|
| [recon-playbook](playbooks/recon-playbook/SKILL.md) | 只有域名，什么都不知道 | 一份带证据和下一步动作的攻击面清单 |
| [api-testing-playbook](playbooks/api-testing-playbook/SKILL.md) | 前后端分离 / 小程序 / 开放 API | 越权矩阵 + 业务逻辑缺陷表 |
| [sqli-playbook](playbooks/sqli-playbook/SKILL.md) | 参数进数据库 | 确认注入 → 拿数据 → 提权/RCE，含报告模板 |
| [xss-playbook](playbooks/xss-playbook/SKILL.md) | 输入回显到页面 | 按上下文选 payload，从弹窗做到接管账号 |
| [ssrf-playbook](playbooks/ssrf-playbook/SKILL.md) | 服务端帮发请求 | 云元数据 / 打穿内网 Redis、Docker、K8s |
| [file-upload-playbook](playbooks/file-upload-playbook/SKILL.md) | 任何接收文件的功能 | 绕过检测拿到 webshell，或证明可执行 |
| [windows-privesc-playbook](playbooks/windows-privesc-playbook/SKILL.md) | 有 Windows 普通 shell | 按清单排查到 SYSTEM，12 类提权点逐个过 |
| [linux-privesc-playbook](playbooks/linux-privesc-playbook/SKILL.md) | 有 Linux 普通 shell | sudo/SUID/cron 三路排查到 root，含 GTFOBins 速查 |

每份的结构固定：

```
用在哪 → 0 前置 → 1..N 步骤（命令 + 判定）→ 判定树 → 常见坑 → 收尾（报告要素）→ 边界
```

## Skills（79，参考用）

### Web / API（22）

`sqli` `xss` `ssrf` `ssti` `xxe` `idor` `rce` `file-upload` `jwt` `oauth` `graphql` `open-redirect` `parameter-pollution` `request-smuggling` `business-logic` `race-condition` `toctou` `api-abuse` `api-security` `waf-bypass` `deserialization` `vuln-classes`

### 系统 / 提权 / 后渗透（16）

`windows-privesc` `linux-privesc` `windows-boundaries` `windows-mitigations` `mitigations` `persistence` `edr-evasion` `anti-forensics` `lateral-movement` `active-directory` `netexec` `keylogger-arch` `data-exfiltration` `initial-access` `c2-frameworks` `advanced-redteam`

### 网络 / 无线 / 射频（16）

`network-attacks` `tls-attacks` `wifi` `wifi-recon` `wpa2-psk` `wpa3-sae` `wpa-enterprise` `wps` `evil-twin` `deauth-disassoc` `krack-fragattacks` `bluetooth-ble` `bluetooth-classic` `z-wave` `zigbee-thread-matter` `lorawan-sub-ghz`

### 云 / 供应链（7）

`cloud` `k8s-attacks` `container-escape` `cicd-pipeline` `cicd-secrets` `supply-chain` `dependency-confusion`

### 二进制 / 漏洞研究（9）

`basic-exploitation` `exploit-development` `exploit-dev-course` `shellcode` `crash-analysis` `fuzzing` `fuzzing-course` `bug-identification` `crypto-attacks`

### 社工 / 情报 / 流程（9）

`phishing` `social-engineering` `osint` `osint-methodology` `reporting` `fast-checking` `ai-security` `iot` `mobile`

## 安装

两个目录都是标准 skill 格式（`SKILL.md` + frontmatter），装进 `~/.workbuddy/skills/` 即可。

Windows：

```powershell
powershell -ExecutionPolicy Bypass -File install.ps1
```

Linux / macOS：

```bash
./install.sh
```

同名目录会先重命名成 `<名字>.bak-<时间戳>`，不覆盖旧数据。

## 结构

```
sec-skills/
├── playbooks/            8 份操作手册
│   └── <name>/SKILL.md
├── skills/               79 份参考手册
│   └── <name>/SKILL.md
├── install.ps1
├── install.sh
├── LICENSE               MIT
└── README.md
```

## 许可

MIT，见 LICENSE。
