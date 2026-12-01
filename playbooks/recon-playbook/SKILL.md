---
name: recon-playbook
description: "信息收集实战手册：从域名到攻击面清单的完整流程。子域枚举、端口服务、技术栈指纹、目录路径、参数发现、历史泄露，每一步给确切命令和判定标准，最后产出一份能直接分派给测试环节的攻击面清单。"
version: 1.0.0
license: MIT
---

> **sec-skills / playbooks** — 每个阶段产出物明确，没有产出就是没做完。

# 信息收集 — 操作手册

## 用在哪

拿到一个域名/IP，还什么都不知道。目标是：**产出一份攻击面清单**，让后面的注入/XSS/越权测试有明确靶子。

不产出清单的 recon 是浪费时间。

## 0. 前置

```bash
# 目录结构先建好，产出全部落盘
mkdir -p recon/{subs,ports,web,fuzz,notes}
cd recon
TARGET=example.com
```

工具清单（缺的按需装）：

| 工具 | 用途 | 装 |
|---|---|---|
| `subfinder` | 被动子域 | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |
| `amass` | 主动+被动子域 | `go install github.com/owasp-amass/amass/v4/...@master` |
| `dnsx` | 批量解析+泛解析检测 | `go install github.com/projectdiscovery/dnsx/cmd/dnsx@latest` |
| `httpx` | 批量探活+指纹 | `go install github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| `nuclei` | 模板化漏扫 | `go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| `ffuf` | 目录/参数爆破 | `go install github.com/ffuf/ffuf/v2@latest` |
| `katana` | 爬虫+JS 解析 | `go install github.com/projectdiscovery/katana/cmd/katana@latest` |
| `nmap` | 端口 | 系统包 |
| `gau`/`waybackurls` | 历史 URL | `go install github.com/lc/gau/v2/cmd/gau@latest` |

## 1. 子域枚举

三路并进：被动（证书/搜索引擎）、主动（爆破）、证书透明度。

```bash
# 1.1 被动（快，覆盖广，不碰目标）
subfinder -d $TARGET -all -silent -o subs/passive.txt

# 1.2 证书透明度日志（crt.sh，无需 key）
curl -s "https://crt.sh/?q=%25.$TARGET&output=json" \
  | python -c "import sys,json;[print(n) for e in json.load(sys.stdin) for n in e['name_value'].split(chr(10))]" \
  | sort -u > subs/crtsh.txt

# 1.3 字典爆破（DNS 解析，会碰目标 DNS，注意速率）
# 字典：https://github.com/danielmiessler/SecLists/raw/master/Discovery/DNS/subdomains-top1million-20000.txt
dnsx -d $TARGET -w subdomains.txt -silent -o subs/brute.txt

# 合并去重
cat subs/*.txt | sed 's/\*\.//' | tr 'A-Z' 'a-z' | sort -u > subs/all.txt
wc -l subs/all.txt
```

**泛解析检测**（必须做，否则 1 万条全是假的）：

```bash
# 随机子域，如果能解析说明是泛解析
RANDOM_SUB="zz$(date +%s)$RANDOM.$TARGET"
dig +short $RANDOM_SUB
# 有 A 记录 = 泛解析，爆破结果要过滤同 IP
```

过滤泛解析 IP：

```bash
WILDCARD_IP=$(dig +short "zz$RANDOM.$TARGET" | head -1)
if [ -n "$WILDCARD_IP" ]; then
  dnsx -l subs/all.txt -a -silent | grep -v "$WILDCARD_IP" | cut -d' ' -f1 > subs/real.txt
else
  cp subs/all.txt subs/real.txt
fi
```

## 2. 探活与指纹

```bash
# 批量探活，保留状态码/标题/技术栈/CDN
httpx -l subs/real.txt -silent -status-code -title -tech-detect -cdn \
  -follow-redirects -o web/alive.txt

# 只保留 200/401/403（有内容的）
grep -E "\[(200|401|403)\]" web/alive.txt | tee web/interesting.txt
```

httpx 输出示例：
```
https://api.example.com [200] [API Gateway] [nginx,Java] [cloudflare]
```

**按技术栈分组**，决定后面打什么：

```bash
grep -i "java\|spring" web/alive.txt > web/stack-java.txt
grep -i "php\|laravel\|thinkphp" web/alive.txt > web/stack-php.txt
grep -i "react\|vue\|angular" web/alive.txt > web/stack-spa.txt
cat web/stack-*.txt | wc -l
```

## 3. 端口与服务

只对**核心资产**扫全端口，子域几百个全扫不现实。

```bash
# 核心资产：主域 + api + admin + 内网段
# 先 fast 扫常见 1000 端口
nmap -sT -Pn -T4 --top-ports 1000 -iL web/core-ips.txt -oN ports/fast.txt

# 对开放的再全端口（-sT 因为多数环境没装 Npcap 驱动）
nmap -sT -Pn -T4 -p- --min-rate 2000 -iL web/core-ips.txt -oN ports/full.txt

# 服务版本 + 默认脚本
nmap -sT -Pn -sV -sC -p 22,80,443,3306,6379,8080,8443,9200 -iL web/core-ips.txt -oN ports/detail.txt
```

关注这些端口（按风险排序）：

| 端口 | 服务 | 为什么重要 |
|---|---|---|
| 6379 | Redis | 未授权 → 写 ssh key/cron |
| 2375/2376 | Docker | 未授权 → 容器逃逸到宿主 |
| 9200/9300 | Elasticsearch | 未授权 → 数据泄露 |
| 27017 | MongoDB | 未授权 → 数据泄露 |
| 8080/9090 | Jenkins/Tomcat | 未授权 → RCE |
| 9000 | Portainer/PHP-FPM | 未授权/RCE |
| 6443/10250 | K8s API/Kubelet | 未授权 → 集群控制 |
| 4505/4506 | SaltStack | 未授权 → RCE |
| 11211 | Memcached | 未授权 → 数据/放大攻击 |
| 22 | SSH | 弱口令/密钥泄露 |

## 4. 目录与路径

按技术栈选字典，别一把梭。

```bash
# 通用
ffuf -u https://target.com/FUZZ -w /path/to/common.txt -mc 200,301,302,401,403 \
  -fs 0 -t 50 -o fuzz/dirs.json -of json

# 备份文件（高价值）
ffuf -u https://target.com/FUZZ -w /path/to/backup-ext.txt -mc 200 -t 30

# API 路径
ffuf -u https://api.target.com/FUZZ -w /path/to/api-endpoints.txt -mc 200,401,403

# 参数名发现（对已知接口）
ffuf -u "https://target.com/api?FUZZ=1" -w /path/to/params.txt -mc 200 -fs <基线大小>
```

`-fs`（过滤大小）是关键：先记基线响应大小，把相同大小的全过滤掉，否则一堆 200 的默认页。

```bash
# 先测基线
curl -s "https://target.com/aaaabbbb" | wc -c   # 例如 1234
# 过滤
ffuf -u https://target.com/FUZZ -w dict.txt -fs 1234
```

**401/403 不是死路**，是存在但需权限，记下来后面做越权。

## 5. 历史与泄露

```bash
# 历史 URL（wayback + commoncrawl）
gau --threads 5 target.com | tee web/historical.txt
waybackurls target.com >> web/historical.txt

# 从中提取有参数的 URL（注入/XSS 的候选）
grep "=" web/historical.txt | sort -u > web/with-params.txt

# 提取 JS 文件
grep -E "\.js($|\?)" web/historical.txt | sort -u > web/js-files.txt

# 提取 API 路径
grep -E "/(api|v1|v2|graphql|rest)/" web/historical.txt | sort -u > web/api-paths.txt
```

**JS 里挖接口**（现代 SPA 的主要攻击面来源）：

```bash
katana -list web/alive.txt -jc -d 3 -silent -o web/crawl.txt
# -jc 解析 JS，提取里面的 API 路径

# 手动扒 JS 里的敏感信息
grep -ohE "(https?://[^\"']+|/[a-zA-Z0-9_/-]+api[a-zA-Z0-9_/-]*)" web/js-files.txt | sort -u
grep -iE "(api_key|apikey|secret|token|access_key|password)['\"]?\s*[:=]" web/js-files.txt
```

**云存储桶**（S3/OSS/GCS 泄露）：

```bash
# 常见命名规则
for name in "$TARGET" "${TARGET}-backup" "${TARGET}-dev" "${TARGET}-assets" "dev-$TARGET"; do
  code=$(curl -s -o /dev/null -w "%{http_code}" "https://$name.s3.amazonaws.com/")
  [ "$code" != "404" ] && echo "$name s3=$code"
done
```

## 6. 指纹与版本

```bash
# 框架/中间件版本（决定打什么 CVE）
whatweb -a 3 https://target.com --log-brief=web/whatweb.txt

# 精确版本（响应头/页面特征）
curl -sI https://target.com | grep -iE "server|x-powered-by|x-aspnet|x-generator"

# WAF 识别
wafw00f https://target.com
```

技术栈 → 攻击方向对照：

| 指纹 | 优先测 |
|---|---|
| Spring Boot（`/actuator`） | actuator 未授权、SpEL 注入、Spring4Shell |
| ThinkPHP | 已知 RCE（按版本） |
| Laravel（`/telescope`） | debug 模式、反序列化 |
| Shiro（`rememberMe`） | 反序列化 RCE |
| Fastjson | 反序列化 |
| Nginx 解析漏洞 | 上传绕过 |
| GraphQL（`/graphql`） | introspection、批量查询 |
| Swagger（`/swagger-ui.html`） | 未授权接口 |

## 7. 判定树

```
子域枚举出多少？
├─ > 100 → 先按 httpx 状态码筛，只测 200/401/403
├─ 10-100 → 全测
└─ < 10 → 可能泛解析误杀，重查 crt.sh，加字典再爆

有没有 401/403 的资产？
├─ 有 → 记下来，后面测越权/认证绕过（这是最容易出洞的地方）
└─ 无 → 正常

有没有带参数的 URL？
├─ 有 → 分派给 sqli/xss/ssrf playbook
└─ 无 → 从 JS/crawl 里挖接口参数

有没有暴露的管理/调试接口？
├─ 有（actuator/swagger/phpinfo/telescope） → 直接测未授权，优先级最高
└─ 无 → 继续常规
```

## 8. 常见坑

| 现象 | 原因 | 处理 |
|---|---|---|
| 子域几万条 | 泛解析 | 随机子域查 IP，过滤同 IP |
| httpx 全部 same 标题 | 统一错误页 | 按 `-status-code` 且 `-title` 不同筛 |
| ffuf 全是 200 | 默认页/软 404 | 先测基线大小，`-fs` 过滤 |
| JS 里挖不出接口 | 打包压缩 | 先 `js-beautify` 格式化再 grep |
| 端口扫不出 | 有 CDN/WAF | 找源站 IP（历史 DNS、证书、邮件头） |
| crt.sh 502 | 接口不稳 | 重试，或用 `certspotter` 替代 |
| 目录爆破被封 | 速率太高 | 降 `-t` 到 10，加 `-p` 延迟 |

## 9. 收尾：攻击面清单

产出 `recon/ATTACK-SURFACE.md`，格式固定：

```markdown
# 攻击面清单 — target.com

## 资产总览
- 子域 47 个，存活 23 个，核心 6 个
- 开放高危端口: 6379(Redis 未授权), 9200(ES 未授权)

## 优先测试目标（按 ROI 排序）

### 1. api.target.com — Spring Boot
- 证据: /actuator/env 返回 200 且含配置
- 测: actuator 未授权、SpEL、Spring4Shell
- 状态: 待测

### 2. admin.target.com — 403 但存在
- 证据: 目录爆破 403，登录页 200
- 测: 认证绕过、默认口令、越权
- 状态: 待测

### 3. www.target.com/search?q= — 带参数
- 证据: historical.txt 里有 32 个带参 URL
- 测: XSS、SQLi
- 状态: 待测

## 原始数据
- 子域: subs/all.txt
- 存活: web/alive.txt
- 端口: ports/full.txt
- 目录: fuzz/dirs.json
```

清单里每条必须有**证据**和**下一步测什么**，没有这两样就是空话。

## 边界

- 主动扫描（爆破/端口）会留日志，确认授权再做
- 速率控制：`-t 10`、nmap `-T3` 起，别一上来打满
- 云存储桶探测只做 HEAD，不下载内容
