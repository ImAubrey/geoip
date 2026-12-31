# 简介

本项目每周四自动生成多种格式 GeoIP 文件，同时提供命令行界面（CLI）工具供用户自行定制 GeoIP 文件，包括但不限于 V2Ray `dat` 格式文件 `geoip.dat`、IPinfo `mmdb` 格式文件 `Country.mmdb`、MaxMind-compatible `mmdb` 格式文件 `Country-maxmind.mmdb`、sing-box `SRS` 格式文件、mihomo `MRS` 格式文件、Clash ruleset 和 Surge ruleset。

This project releases various formats of GeoIP files automatically every Thursday, and provides a command line interface(CLI) tool for users to customize their own GeoIP files, including but not limited to V2Ray `dat` format file `geoip.dat`, IPinfo `mmdb` format file `Country.mmdb`, MaxMind-compatible `mmdb` format file `Country-maxmind.mmdb`, sing-box `SRS` format files, mihomo `MRS` format files, Clash ruleset files and Surge ruleset files.

## 与 IPinfo 官方 GeoIP 数据的区别

本项目默认使用 [IPinfo Lite MMDB 数据](https://ipinfo.io/developers/ipinfo-lite-database)生成各个国家和地区的 GeoIP 文件，并使用同一数据库中的 ASN 字段生成新增 ASN 类别。若 IPinfo 未覆盖某些地址段，则使用 MaxMind GeoLite2 Country 作为 fallback 补充；已被 IPinfo 覆盖的地址段不会被 MaxMind 覆盖。所有可供使用的国家和地区 geoip 类别（如 `geoip:cn`，两位英文字母表示国家和地区），请查看：[https://www.iban.com/country-codes](https://www.iban.com/country-codes)。

另外，本项目对 IPinfo 官方 GeoIP 数据做了修改和新增：

- 中国大陆 IPv4 地址数据融合了 [IPIP.net](https://github.com/17mon/china_ip_list/blob/master/china_ip_list.txt) 和 [@gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip/blob/ip-lists/china.txt)
- 中国大陆 IPv6 地址数据融合了 IPinfo 和 [@gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip/blob/ip-lists/china6.txt)
- 新增类别（方便有特殊需求的用户使用）：
  - `geoip:amazon-ec2`（`GEOIP,AMAZON-EC2`）
  - `geoip:anycast`（`GEOIP,ANYCAST`）
  - `geoip:apple`（`GEOIP,APPLE`）
  - `geoip:cloudflare`（`GEOIP,CLOUDFLARE`）
  - `geoip:cloudflare-warp`（`GEOIP,CLOUDFLARE-WARP`）
  - `geoip:cloudflare-warp-egress`（`GEOIP,CLOUDFLARE-WARP-EGRESS`）
  - `geoip:cloudflare-warp-ingress`（`GEOIP,CLOUDFLARE-WARP-INGRESS`）
  - `geoip:cloudfront`（`GEOIP,CLOUDFRONT`）
  - `geoip:facebook`（`GEOIP,FACEBOOK`）
  - `geoip:fastly`（`GEOIP,FASTLY`）
  - `geoip:google`（`GEOIP,GOOGLE`）
  - `geoip:netflix`（`GEOIP,NETFLIX`）
  - `geoip:telegram`（`GEOIP,TELEGRAM`）
  - `geoip:tencent`（`GEOIP,TENCENT`）
  - `geoip:tencent-voov`（`GEOIP,TENCENT-VOOV`）
  - `geoip:twitter`（`GEOIP,TWITTER`）
  - `geoip:tor`（`GEOIP,TOR`）
  - `geoip:unwelcome-ip`（`GEOIP,UNWELCOME-IP`），见[不受欢迎的 IP](#不受欢迎的-ip)

`geoip:apple` 根据 IPinfo Lite 中的 ASN 数据收录 `AS714` 和 `AS6185` 的 IPv4／IPv6 地址段；ASN 归属参考 [Apple 的 PeeringDB 记录](https://www.peeringdb.com/asn/714)。该分类与 `intl-cdn` 可同时命中，范围不涵盖 Apple 使用的所有第三方 CDN。此 fork 的数据请使用 [ImAubrey/geoip Releases](https://github.com/ImAubrey/geoip/releases/latest) 中的 `geoip.dat`，或 [release 分支的独立 apple 数据](https://github.com/ImAubrey/geoip/blob/release/text/apple.txt)。

`geoip:tencent` 使用同一 IPinfo Lite ASN 数据，收录 [腾讯国内／全球网络与腾讯云](https://www.peeringdb.com/org/8332)（`AS45090`、`AS132203`、`AS132591`）、[腾讯云北京](https://rdap.apnic.net/autnum/133478)（`AS133478`）、[腾讯泰国](https://rdap.apnic.net/autnum/137876)（`AS137876`）和 [EdgeOne／ACE CDN](https://www.peeringdb.com/asn/139341)（`AS139341`）。该分类也会覆盖腾讯云客户的服务器流量，不能直接等同于微信或 QQ；可从上述 fork 的 Releases 获取 `geoip.dat`，或查看 [独立 tencent 数据](https://github.com/ImAubrey/geoip/blob/release/text/tencent.txt)。

### 中国大陆运营商与云厂商类别

- `geoip:cn-ct`（中国电信）、`geoip:cn-cu`（中国联通）、`geoip:cn-cm`（中国移动）：直接使用 [@gaoyifan/china-operator-ip](https://github.com/gaoyifan/china-operator-ip/tree/ip-lists) 的 `chinanet`、`unicom`、`cmcc` 列表（IPv4／IPv6）。这些列表按 BGP 路由的起源 ASN 划分运营商。
- `geoip:cn-aliyun`（阿里云）、`geoip:cn-tencentcloud`（腾讯云）、`geoip:cn-huaweicloud`（华为云）、`geoip:cn-jdcloud`（京东云）：各云厂商在中国大陆使用的 IPv4／IPv6 地址。

云厂商类别的生成方式：先把下面两部分合在一起，再只保留 IPinfo Lite 把网段定位在中国大陆（`country_code` 为 `CN`）的部分。

1. 云厂商自己的 ASN 宣告的网段，每周随 IPinfo Lite 数据自动更新：
   - 阿里云：`AS37963`、`AS45102`、`AS24429`（阿里 CDN）、`AS134963`、`AS203513`
   - 腾讯云：`AS45090`、`AS132203`、`AS132591`、`AS133478`、`AS137876`、`AS139341`（与 `geoip:tencent` 相同）
   - 华为云：`AS55990`、`AS136907`、`AS141180`、`AS151610`
   - 京东云：`AS131486`、`AS137753`
2. APNIC／CNNIC 登记给云厂商的地址块，保存在 [`custom/cn-cloud/`](custom/cn-cloud)。京东云的大部分地址和华为云的一部分地址由中国电信、中国联通的 ASN 宣告，只看 ASN 会漏掉。这些文件由 `scripts/build_cn_cloud_registry.py` 从 APNIC whois 数据生成。登记信息变化很慢，所以构建时不重新下载，需要更新时手动运行一次再提交。

使用时请注意：

- 收录按 ASN 和登记信息判断，同一网络里云厂商自己的业务（例如淘宝、微信）和云上客户的服务器都会命中，不能等同于某一款产品。
- 香港、新加坡等境外区域不属于这些类别，它们在 `hk`、`sg` 等地区类别中。
- 由运营商 ASN 宣告的云地址会同时属于 `cn-ct`／`cn-cu`／`cn-cm`。如果希望云厂商规则优先，请把云厂商类别写在运营商类别之前。
- 已登记但当前没有宣告的地址块也会收录，厂商以后启用时可以直接命中。

独立数据见 release 分支，例如 [cn-aliyun](https://github.com/ImAubrey/geoip/blob/release/text/cn-aliyun.txt)、[cn-tencentcloud](https://github.com/ImAubrey/geoip/blob/release/text/cn-tencentcloud.txt)、[cn-huaweicloud](https://github.com/ImAubrey/geoip/blob/release/text/cn-huaweicloud.txt)、[cn-jdcloud](https://github.com/ImAubrey/geoip/blob/release/text/cn-jdcloud.txt)。

`geoip:amazon-ec2` 根据 [AWS 官方 IP 地址范围](https://ip-ranges.amazonaws.com/ip-ranges.json)动态收录标记为 `EC2` 的 IPv4／IPv6 网段。`geoip:tencent-voov` 收录[腾讯会议会议室连接器企业防火墙配置](https://meeting.tencent.com/support/topic/172)公布的 IP 网段。

`geoip:anycast` 使用 [LACeS Anycast Census](https://github.com/ut-dacs/Anycast-Census) 每日更新的 IPv4／IPv6 测量数据，采用项目作者推荐的高置信度条件（任一 Anycast-based 探测位置数大于 3，或任一 latency-based 探测位置数大于 1），并排除标记为部分 Anycast 的 IPv4 网段。收录的地址会从所有两位 ISO 国家／地区代码类别中移除，但仍可同时属于 `cloudflare`、`google` 等服务类别。

`geoip:cloudflare-warp-ingress` 收录 [Cloudflare 官方防火墙文档](https://developers.cloudflare.com/cloudflare-one/team-and-resources/devices/cloudflare-one-client/deployment/firewall/#warp-ingress-ip)公布的 Consumer WARP、WireGuard、MASQUE 和 FedRAMP High 接入端点。`geoip:cloudflare-warp-egress` 根据 Cloudflare 官方 [`local-ip-ranges.csv`](https://api.cloudflare.com/local-ip-ranges.csv) 动态生成，覆盖其 forward-proxy 产品使用的出口地址；该数据包含 WARP／1.1.1.1 出口，但官方没有保证其中只有 WARP。`geoip:cloudflare-warp` 是接入与出口分类的并集。DAT、SRS、MRS 和文本产物保留 `cloudflare-warp-ingress`／`cloudflare-warp-egress` ⊂ `cloudflare-warp` ⊂ `cloudflare` 的重叠关系；MMDB 格式只能为单个地址保存一个类别，因此其中使用总类 `CLOUDFLARE-WARP`。

### 不受欢迎的 IP

`geoip:unwelcome-ip` 收录网页跟踪、广告、HTTPDNS 和恶意软件使用的服务器 IP。这类服务器常被程序直接按 IP 连接，按域名拦截的规则碰不到它们。规则里只引用总分类即可，需要分开处理时用次分类：

| 分类 | 内容 |
| --- | --- |
| `geoip:unwelcome-ip` | 下面各项的合集 |
| `geoip:unwelcome-ip-tracker` | 访客行为统计的上报服务器 |
| `geoip:unwelcome-ip-ads` | 广告投放接口服务器 |
| `geoip:unwelcome-ip-httpdns` | App 绕过系统 DNS 时使用的 HTTPDNS 服务器 |
| `geoip:unwelcome-ip-malware` | 恶意软件、钓鱼和恶意广告服务器 |

`tracker` 和 `ads` 来自一组中文成人内容站点共用的后台。站点把服务器列表加密后写在网页里，解密密钥在同一页面加载的脚本中。[`scripts/build_unwelcome_ip.py`](scripts/build_unwelcome_ip.py) 下载 [`sources.txt`](custom/unwelcome-ip/sources.txt) 中的页面并解出列表，固定入口不足两个可用时改用 urlscan 的公开记录寻找其他站点。[工作流](.github/workflows/unwelcome-ip.yml)每 6 小时运行一次，列表有变化才提交，并启动一次完整构建。

地址要同时满足两个条件才会收录：至少两个站点都列出它，并且它在 Amazon 公布的 EC2 网段内。读取失败、出现网段外的地址或数量异常时，任务报错并保留上一次的列表。后台停用的地址会标上停用日期，再保留 30 天，因为已经打开的旧页面还会连接它们。

`httpdns` 和 `malware` 来自公开列表，由 [`scripts/build_unwelcome_feeds.py`](scripts/build_unwelcome_feeds.py) 生成，[工作流](.github/workflows/unwelcome-ip-feeds.yml)每天运行一次：

- `httpdns`：[VirgilClyne/GetSomeFries](https://github.com/VirgilClyne/GetSomeFries)（GPL-3.0），加上手工清单 [`httpdns-fixed.txt`](custom/unwelcome-ip/httpdns-fixed.txt)，其中包含已归档的 [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)（GPL-2.0）的 BlockHttpDNS 列表。
- `malware`：[HaGeZi 威胁情报 IP 列表](https://gitlab.com/hagezi/mirror)（GPL-3.0），加上 [AdGuard 过滤规则](https://github.com/AdguardTeam/AdguardFilters)（GPL-3.0）中直接拦截整个 IP 的规则。

公开列表里的地址如果属于 CDN、Anycast、公共 DNS 或 Tor，会被去掉，以免连带拦截共用该 IP 的其他网站。任何一个来源读取失败或数量异常时，任务报错并保留上一次的列表。

这些分类不写入 `Country*.mmdb`，对应 IP 的国家识别结果不变。

同一类后台中使用域名的部分见 [ImAubrey/v2ray-rules-dat](https://github.com/ImAubrey/v2ray-rules-dat) 的 `geosite:unwelcome-domain`。

只需要这一类数据时，可以单独下载 [unwelcome-ip.dat](https://raw.githubusercontent.com/ImAubrey/geoip/release/dat/unwelcome-ip.dat)，在规则中写 `ext:unwelcome-ip.dat:unwelcome-ip`。

## 下载地址与使用方法

本项目发布的所有 GeoIP 文件，请查看 [release 分支](https://github.com/Loyalsoldier/geoip/tree/release)。以下是部分格式 GeoIP 文件的下载地址：

> 如果无法访问域名 `raw.githubusercontent.com`，可以使用第二个地址 `cdn.jsdelivr.net`。
> 如果无法访问域名 `cdn.jsdelivr.net`，可以将其替换为 `fastly.jsdelivr.net`。
>
> *.sha256sum 为校验文件。

### V2Ray dat 格式文件

> 适用于 [V2Ray](https://github.com/v2fly/v2ray-core)、[Xray-core](https://github.com/XTLS/Xray-core)、[mihomo](https://github.com/MetaCubeX/mihomo/tree/Meta)、[hysteria](https://github.com/apernet/hysteria)、[Trojan-Go](https://github.com/p4gefau1t/trojan-go)。

> 此 dat 格式文件不能用于 Nginx。

- **geoip.dat**：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/geoip.dat](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/geoip.dat)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/geoip.dat](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/geoip.dat)
- **geoip.dat.sha256sum**：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/geoip.dat.sha256sum](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/geoip.dat.sha256sum)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/geoip.dat.sha256sum](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/geoip.dat.sha256sum)
- **geoip-only-cn-private.dat**（精简版 GeoIP，只包含 `geoip:cn` 和 `geoip:private`）：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/geoip-only-cn-private.dat](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/geoip-only-cn-private.dat)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/geoip-only-cn-private.dat](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/geoip-only-cn-private.dat)
- **geoip-only-cn-private.dat.sha256sum**：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/geoip-only-cn-private.dat.sha256sum](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/geoip-only-cn-private.dat.sha256sum)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/geoip-only-cn-private.dat.sha256sum](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/geoip-only-cn-private.dat.sha256sum)
- **geoip-asn.dat**（精简版 GeoIP，只包含上述新增类别）：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/geoip-asn.dat](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/geoip-asn.dat)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/geoip-asn.dat](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/geoip-asn.dat)
- **geoip-asn.dat.sha256sum**：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/geoip-asn.dat.sha256sum](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/geoip-asn.dat.sha256sum)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/geoip-asn.dat.sha256sum](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/geoip-asn.dat.sha256sum)
- **cn.dat**（精简版 GeoIP，只包含 `geoip:cn`）：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/cn.dat](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/cn.dat)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/cn.dat](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/cn.dat)
- **cn.dat.sha256sum**：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/cn.dat.sha256sum](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/cn.dat.sha256sum)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/cn.dat.sha256sum](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/cn.dat.sha256sum)
- **private.dat**（精简版 GeoIP，只包含 `geoip:private`）：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/private.dat](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/private.dat)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/private.dat](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/private.dat)
- **private.dat.sha256sum**：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/private.dat.sha256sum](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/private.dat.sha256sum)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/private.dat.sha256sum](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/private.dat.sha256sum)
- **所有国家 / 地区 / 新增类别**的 dat 格式文件，请查看本项目 `release` 分支下的 [dat 目录](https://github.com/Loyalsoldier/geoip/tree/release/dat)。

#### dat 格式文件使用方法

<details>
  <summary>点击查看在 <b>V2Ray</b> 和 <b>Xray-core</b> 中的使用方法</summary>
  <br/>
  <p>需要先下载 <code>.dat</code> 格式文件，并放置在程序目录内。</p>

```json
"routing": {
  "rules": [
    {
      "type": "field",
      "outboundTag": "Direct",
      "ip": [
        "geoip:cn",
        "geoip:private",
        "ext:cn.dat:cn",
        "ext:private.dat:private",
        "ext:geoip-only-cn-private.dat:cn",
        "ext:geoip-only-cn-private.dat:private"
      ]
    },
    {
      "type": "field",
      "outboundTag": "Proxy",
      "ip": [
        "geoip:us",
        "geoip:jp",
        "geoip:facebook",
        "geoip:telegram",
        "ext:geoip-asn.dat:facebook",
        "ext:geoip-asn.dat:telegram"
      ]
    }
  ]
}
```
</details>

<details>
  <summary>点击查看在 <b>mihomo</b> 中的使用方法</summary>

```yaml
geodata-mode: true
geox-url:
  geoip: "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/geoip.dat"
```
</details>

<details>
  <summary>点击查看在 <b>hysteria</b> 中的使用方法</summary>
  <br/>
  <p>需要先下载 <code>.dat</code> 格式文件，并放置在 hysteria 程序目录内。</p>

```
direct(geoip:cn)
proxy(geoip:telegram)
proxy(geoip:us)
```
</details>

<details>
  <summary>点击查看在 <b>Trojan-Go</b> 中的使用方法</summary>
  <br/>
  <p>需要先下载 <code>.dat</code> 格式文件，并放置在 Trojan-Go 程序目录内。</p>

```json
"router": {
  "enabled": true,
  "bypass": ["geoip:cn"],
  "proxy": ["geoip:telegram", "geoip:us"],
  "block": ["geoip:jp"],
  "default_policy": "proxy",
  "geoip": "./geoip.dat"
}
```
</details>

---

### MMDB 格式文件

IPinfo Lite 官方 MMDB 数据源：

> 主要作为本项目构建数据源发布。下游客户端通常建议使用下方本项目生成的 `Country*.mmdb` 文件。

- **IPinfo-Lite.mmdb**：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/IPinfo-Lite.mmdb](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/IPinfo-Lite.mmdb)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/IPinfo-Lite.mmdb](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/IPinfo-Lite.mmdb)
- **IPinfo-Lite.mmdb.sha256sum**：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/IPinfo-Lite.mmdb.sha256sum](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/IPinfo-Lite.mmdb.sha256sum)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/IPinfo-Lite.mmdb.sha256sum](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/IPinfo-Lite.mmdb.sha256sum)

本项目生成的**国家/地区**类型 mmdb 文件：

> 除 `Country-maxmind.mmdb` 外，默认产物均以 IPinfo 数据为主，并仅用 MaxMind 补充 IPinfo 未覆盖的地址段。`Country.mmdb` 默认使用 IPinfo 字段格式。需要 MaxMind-compatible 字段格式的客户端，请使用 `Country-maxmind.mmdb`。

- **Country.mmdb**（IPinfo 格式增强版 GeoIP，包含国家/地区类别，以及上述新增类别）：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country.mmdb](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country.mmdb)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country.mmdb](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country.mmdb)
- **Country.mmdb.sha256sum**：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country.mmdb.sha256sum](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country.mmdb.sha256sum)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country.mmdb.sha256sum](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country.mmdb.sha256sum)
- **Country-maxmind.mmdb**（MaxMind-compatible 格式增强版 GeoIP，包含国家/地区类别，以及上述新增类别）：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-maxmind.mmdb](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-maxmind.mmdb)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-maxmind.mmdb](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-maxmind.mmdb)
- **Country-maxmind.mmdb.sha256sum**：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-maxmind.mmdb.sha256sum](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-maxmind.mmdb.sha256sum)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-maxmind.mmdb.sha256sum](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-maxmind.mmdb.sha256sum)
- **Country-without-asn.mmdb**（MaxMind-compatible 传统版 GeoIP，只包含国家/地区类别，不包含上述新增类别）：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-without-asn.mmdb](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-without-asn.mmdb)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-without-asn.mmdb](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-without-asn.mmdb)
- **Country-without-asn.mmdb.sha256sum**：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-without-asn.mmdb.sha256sum](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-without-asn.mmdb.sha256sum)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-without-asn.mmdb.sha256sum](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-without-asn.mmdb.sha256sum)
- **Country-only-cn-private.mmdb**（精简版 GeoIP，只包含 `GEOIP,CN` 和 `GEOIP,PRIVATE`）：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-only-cn-private.mmdb](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-only-cn-private.mmdb)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-only-cn-private.mmdb](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-only-cn-private.mmdb)
- **Country-only-cn-private.mmdb.sha256sum**：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-only-cn-private.mmdb.sha256sum](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-only-cn-private.mmdb.sha256sum)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-only-cn-private.mmdb.sha256sum](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-only-cn-private.mmdb.sha256sum)
- **Country-asn.mmdb**（精简版 GeoIP，只包含上述新增类别）：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-asn.mmdb](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-asn.mmdb)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-asn.mmdb](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-asn.mmdb)
- **Country-asn.mmdb.sha256sum**：
  - [https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-asn.mmdb.sha256sum](https://raw.githubusercontent.com/Loyalsoldier/geoip/release/Country-asn.mmdb.sha256sum)
  - [https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-asn.mmdb.sha256sum](https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-asn.mmdb.sha256sum)

#### mmdb 格式文件使用方法

<details>
  <summary>点击查看在 <b>Clash</b> 中的使用方法</summary>
  <br/>
  <p>需要先下载 <code>Country-maxmind.mmdb</code>，命名为 <code>Country.mmdb</code>，并放置在 Clash 程序目录内。</p>

```yaml
rules:
  - GEOIP,PRIVATE,policy,no-resolve
  - GEOIP,FACEBOOK,policy
  - GEOIP,CN,policy,no-resolve
```
</details>

<details>
  <summary>点击查看在 <b>mihomo</b> 中的使用方法</summary>

```yaml
geodata-mode: true
geox-url:
  mmdb: "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/Country-maxmind.mmdb"
```
</details>

<details>
  <summary>点击查看在 <b>Shadowrocket</b> 中的使用方法</summary>
  <br/>
  <p>需要将下载地址填入到 Shadowrocket 的设置中。</p>

```conf
[Rule]
GEOIP,PRIVATE,DIRECT
GEOIP,FACEBOOK,PROXY
GEOIP,CN,DIRECT
```
</details>

<details>
  <summary>点击查看在 <b>Quantumult X</b> 中的使用方法</summary>
  <br/>
  <p>需要将下载地址填入到 Quantumult X 的设置中。</p>

```conf
[filter_local]
GEOIP,PRIVATE,DIRECT
GEOIP,FACEBOOK,PROXY
GEOIP,CN,DIRECT
```
</details>

<details>
  <summary>点击查看在 <b>Surge</b> 中的使用方法</summary>
  <br/>
  <p>需要将下载地址填入到 Surge 的设置中。</p>

```conf
[Rule]
GEOIP,PRIVATE,policy,no-resolve
GEOIP,FACEBOOK,policy
GEOIP,CN,policy,no-resolve
```
</details>

---

### sing-box SRS 格式文件

> 适用于 [sing-box](https://github.com/SagerNet/sing-box)。

请查看本项目 `release` 分支下的 [srs 目录](https://github.com/Loyalsoldier/geoip/tree/release/srs)。

#### SRS 格式文件使用方法

<details>
  <summary>点击查看在 <b>sing-box</b> 中的使用方法</summary>

```json
"route": {
  "rules": [
    {
      "rule_set": "geoip-cn",
      "outbound": "direct"
    },
    {
      "rule_set": "geoip-us",
      "outbound": "block"
    }
  ],
  "rule_set": [
    {
      "tag": "geoip-cn",
      "type": "remote",
      "format": "binary",
      "url": "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/srs/cn.srs"
    },
    {
      "tag": "geoip-us",
      "type": "remote",
      "format": "binary",
      "url": "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/srs/us.srs"
    }
  ]
}
```
</details>

---

### mihomo MRS 格式文件

> 适用于 [mihomo](https://github.com/MetaCubeX/mihomo/tree/Meta)。

请查看本项目 `release` 分支下的 [mrs 目录](https://github.com/Loyalsoldier/geoip/tree/release/mrs)。

#### MRS 格式文件使用方法

<details>
  <summary>点击查看在 <b>mihomo</b> 中的使用方法</summary>

```yaml
rule-providers:
  cn-cidr:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/mrs/cn.mrs"
    path: ./mrs/geoip/cn.mrs
    interval: 86400

  google-cidr:
    type: http
    behavior: ipcidr
    format: mrs
    url: "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/mrs/google.mrs"
    path: ./mrs/geoip/google.mrs
    interval: 86400

rules:
  - RULE-SET,cn-cidr,DIRECT
  - RULE-SET,google-cidr,PROXY,no-resolve
```
</details>

---

### Clash ruleset 文件

> 适用于 [Clash Premium](https://github.com/Dreamacro/clash)、[mihomo](https://github.com/MetaCubeX/mihomo/tree/Meta)。

请查看本项目 `release` 分支下的 [clash 目录](https://github.com/Loyalsoldier/geoip/tree/release/clash)。

#### Clash ruleset 使用方法

<details>
  <summary>点击查看在 <b>Clash Premium</b> 和 <b>mihomo</b> 中的使用方法</summary>

```yaml
rule-providers:
  cn-cidr:
    type: http
    behavior: ipcidr
    format: yaml
    url: "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/clash/ipcidr/cn.txt"
    path: ./ruleset/ipcidr/cn.yaml
    interval: 86400

  telegram-cidr:
    type: http
    behavior: ipcidr
    format: yaml
    url: "https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/clash/ipcidr/telegram.txt"
    path: ./ruleset/ipcidr/telegram.yaml
    interval: 86400

rules:
  - RULE-SET,cn-cidr,DIRECT
  - RULE-SET,telegram-cidr,PROXY,no-resolve
```
</details>

---

### Surge ruleset 文件

> 适用于 [Surge](https://nssurge.com)。

请查看本项目 `release` 分支下的 [surge 目录](https://github.com/Loyalsoldier/geoip/tree/release/surge)。

#### Surge ruleset 使用方法

<details>
  <summary>点击查看在 <b>Surge</b> 中的使用方法</summary>

```conf
[Rule]
RULE-SET,https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/surge/us.txt,REJECT
RULE-SET,https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/surge/cn.txt,DIRECT
RULE-SET,https://cdn.jsdelivr.net/gh/Loyalsoldier/geoip@release/surge/telegram.txt,PROXY,no-resolve
```
</details>

---

### 纯文本 txt 格式文件

请查看本项目 `release` 分支下的 [text 目录](https://github.com/Loyalsoldier/geoip/tree/release/text)。

---

### Nginx `allow` 和 `deny` 文件

请查看本项目 `release` 分支下的 [nginx 目录](https://github.com/Loyalsoldier/geoip/tree/release/nginx)。

---

## 自行定制 GeoIP 文件

可通过以下几种方式自行定制 GeoIP 文件：

- **在线生成**：[Fork](https://github.com/Loyalsoldier/geoip/fork) 本仓库后，修改自己仓库内的配置文件 `config.json` 和 GitHub Workflow `.github/workflows/build.yml`
- **本地生成**：
  - 安装 [Golang](https://go.dev/dl/) 和 [Git](https://git-scm.com)
  - 拉取项目代码: `git clone https://github.com/Loyalsoldier/geoip.git`
  - 进入项目根目录：`cd geoip`
  - 修改配置文件 `config.json`
  - 运行代码：`go run ./ convert -c ./config.json`

**特别说明：**

- **在线生成**：[Fork](https://github.com/Loyalsoldier/geoip/fork) 本项目后，需要在自己仓库的 **[Settings]** 页面的左侧边栏 **[Secrets and variables]** 下的 **[Actions]** 选项卡页面中添加名为 **IPINFO_TOKEN** 和 **MAXMIND_GEOLITE2_LICENSE** 的 secrets，否则 GitHub Actions 会运行失败。`IPINFO_TOKEN` 的值为 IPinfo 账号的 access token；`MAXMIND_GEOLITE2_LICENSE` 的值为 MaxMind 账号的 license key。
- **本地生成**：需要提前从 IPinfo 下载 `ipinfo_lite.mmdb`，并放到名为 `ipinfo` 的目录；同时需要下载 MaxMind `GeoLite2-Country.mmdb`，并放到名为 `geolite2` 的目录，用于补充 IPinfo 未覆盖的地址段。

### 概念解析

本项目有两个概念：`input` 和 `output`。`input` 指数据源（data source）及其输入格式，`output` 指数据的去向（data destination）及其输出格式。CLI 的作用就是通过读取配置文件中的选项，聚合用户提供的所有数据源，去重，将其转换为目标格式，并输出到文件。

These two concepts are notable: `input` and `output`. The `input` is the data source and its input format, whereas the `output` is the destination of the converted data and its output format. What the CLI does is to aggregate all input format data, then convert them to output format and write them to GeoIP files by using the options in the config file.

### 支持的格式

关于每种格式所支持的配置选项，查看本项目 [`configuration.md`](https://github.com/Loyalsoldier/geoip/blob/HEAD/configuration.md) 文件。

支持的 `input` 输入格式：

- **text**：纯文本 IP 和 CIDR（例如：`1.1.1.1` 或 `1.0.0.0/24`）
- **stdin**：从 standard input 获取纯文本 IP 和 CIDR（例如：`1.1.1.1` 或 `1.0.0.0/24`）
- **private**：局域网和私有网络 CIDR（例如：`192.168.0.0/16` 和 `127.0.0.0/8`）
- **cutter**：用于裁剪前置步骤中的数据
- **json**：JSON 数据格式
- **v2rayGeoIPDat**：V2Ray GeoIP dat 数据格式（`geoip.dat`）
- **maxmindMMDB**：MaxMind GeoLite2 country mmdb 数据格式（`GeoLite2-Country.mmdb`）
- **maxmindGeoLite2ASNCSV**：MaxMind GeoLite2 ASN CSV 数据格式（`GeoLite2-ASN-CSV.zip`）
- **maxmindGeoLite2CountryCSV**：MaxMind GeoLite2 country CSV 数据格式（`GeoLite2-Country-CSV.zip`）
- **dbipCountryMMDB**：DB-IP country mmdb 数据格式（`dbip-country-lite.mmdb`）
- **ipinfoCountryMMDB**：IPInfo Lite / country mmdb 数据格式（`ipinfo_lite.mmdb`）
- **ipinfoASNMMDB**：IPInfo Lite ASN mmdb 数据格式（`ipinfo_lite.mmdb`）
- **maxmindMMDBFallback**：只在主 MMDB 未覆盖地址段时补充 MaxMind country mmdb 数据
- **mihomoMRS**：mihomo MRS 数据格式（`geoip-cn.mrs`）
- **singboxSRS**：sing-box SRS 数据格式（`geoip-cn.srs`）
- **clashRuleSetClassical**：[classical 类型的 Clash RuleSet](https://github.com/Dreamacro/clash/wiki/premium-core-features#classical)
- **clashRuleSet**：[ipcidr 类型的 Clash RuleSet](https://github.com/Dreamacro/clash/wiki/premium-core-features#ipcidr)
- **surgeRuleSet**：[Surge RuleSet](https://manual.nssurge.com/rule/ruleset.html)

支持的 `output` 输出格式：

- **text**：纯文本 CIDR（例如：`1.0.0.0/24`）
- **stdout**：将纯文本 CIDR 输出到 standard output（例如：`1.0.0.0/24`）
- **lookup**：从指定的列表中查找指定的 IP 或 CIDR
- **v2rayGeoIPDat**：V2Ray GeoIP dat 数据格式（`geoip.dat`）
- **maxmindMMDB**：MaxMind GeoLite2 country mmdb 数据格式（`GeoLite2-Country.mmdb`）
- **dbipCountryMMDB**：DB-IP country mmdb 数据格式（`dbip-country-lite.mmdb`）
- **ipinfoCountryMMDB**：IPInfo Lite / country mmdb 数据格式（`ipinfo_lite.mmdb`）
- **mihomoMRS**：mihomo MRS 数据格式（`geoip-cn.mrs`）
- **singboxSRS**：sing-box SRS 数据格式（`geoip-cn.srs`）
- **clashRuleSetClassical**：[classical 类型的 Clash RuleSet](https://github.com/Dreamacro/clash/wiki/premium-core-features#classical)
- **clashRuleSet**：[ipcidr 类型的 Clash RuleSet](https://github.com/Dreamacro/clash/wiki/premium-core-features#ipcidr)
- **surgeRuleSet**：[Surge RuleSet](https://manual.nssurge.com/rule/ruleset.html)

### 注意事项

由于 MaxMind、DB-IP、IPInfo 的 mmdb 文件格式的限制，当不同列表的 IP 或 CIDR 数据有交集或重复项时，后写入的列表的 IP 或 CIDR 数据会覆盖（overwrite）之前已写入的列表的数据。譬如，IP `1.1.1.1` 同属于列表 `AU` 和列表 `Cloudflare`。如果 `Cloudflare` 在 `AU` 之后写入，则 IP `1.1.1.1` 归属于列表 `Cloudflare`。

为了确保某些指定的列表、被修改的列表一定囊括属于它的所有 IP 或 CIDR 数据，可在 `output` 相应输出格式的配置中增加选项 `overwriteList`，该选项中指定的列表会在最后逐一写入，列表中最后一项优先级最高。若已设置选项 `wantedList`，则无需设置 `overwriteList`。`wantedList` 中指定的列表会在最后逐一写入，列表中最后一项优先级最高。

## CLI 功能展示

可通过 `go install -v github.com/Loyalsoldier/geoip@latest` 直接安装 CLI 工具。

CLI 提供的功能如下：

- 列出支持的 `input` 和 `output` 格式（`list`）
- GeoIP 数据格式转换（`convert`）
- 查找 IP 或 CIDR 所在类别（`lookup`）
- 去重和合并 IP 与 CIDR（`merge`）

### 总览

```bash
$ ./geoip
geoip is a convenient tool to merge, convert and lookup IP & CIDR from various formats of geoip data.

Usage:
  geoip [command]

Available Commands:
  convert     Convert geoip data from one format to another by using config file
  help        Help about any command
  list        List all available input and output formats
  lookup      Lookup specified IP or CIDR in specified lists
  merge       Merge plaintext IP & CIDR from standard input, then print to standard output

Flags:
  -h, --help   help for geoip

Use "geoip [command] --help" for more information about a command.
```

### 列出支持的 `input` 和 `output` 格式（`list`）

```bash
$ ./geoip list
All available input formats:
  - clashRuleSet (Convert ipcidr type of Clash RuleSet to other formats)
  - clashRuleSetClassical (Convert classical type of Clash RuleSet to other formats (just processing IP & CIDR lines))
  - cutter (Remove data from previous steps)
  - dbipCountryMMDB (Convert DB-IP country mmdb database to other formats)
  - ipinfoASNMMDB (Convert IPInfo ASN mmdb database to other formats)
  - ipinfoCountryMMDB (Convert IPInfo country mmdb database to other formats)
  - json (Convert JSON data to other formats)
  - maxmindMMDBFallback (Use MaxMind country mmdb only for ranges missing from the primary mmdb)
  - maxmindGeoLite2ASNCSV (Convert MaxMind GeoLite2 ASN CSV data to other formats)
  - maxmindGeoLite2CountryCSV (Convert MaxMind GeoLite2 country CSV data to other formats)
  - maxmindMMDB (Convert MaxMind mmdb database to other formats)
  - mihomoMRS (Convert mihomo MRS data to other formats)
  - private (Convert LAN and private network CIDR to other formats)
  - singboxSRS (Convert sing-box SRS data to other formats)
  - stdin (Accept plaintext IP & CIDR from standard input, separated by newline)
  - surgeRuleSet (Convert Surge RuleSet to other formats (just processing IP & CIDR lines))
  - test (Convert specific CIDR to other formats (for test only))
  - text (Convert plaintext IP & CIDR to other formats)
  - v2rayGeoIPDat (Convert V2Ray GeoIP dat to other formats)

All available output formats:
  - clashRuleSet (Convert data to ipcidr type of Clash RuleSet)
  - clashRuleSetClassical (Convert data to classical type of Clash RuleSet)
  - dbipCountryMMDB (Convert data to DB-IP country mmdb database format)
  - ipinfoCountryMMDB (Convert data to IPInfo country mmdb database format)
  - lookup (Lookup specified IP or CIDR from various formats of data)
  - maxmindMMDB (Convert data to MaxMind mmdb database format)
  - mihomoMRS (Convert data to mihomo MRS format)
  - singboxSRS (Convert data to sing-box SRS format)
  - stdout (Convert data to plaintext CIDR format and output to standard output)
  - surgeRuleSet (Convert data to Surge RuleSet)
  - text (Convert data to plaintext CIDR format)
  - v2rayGeoIPDat (Convert data to V2Ray GeoIP dat format)
```

### 去重和合并 IP 与 CIDR（`merge`）

```bash
$ curl -s https://core.telegram.org/resources/cidr.txt | ./geoip merge -t ipv4
91.105.192.0/23
91.108.4.0/22
91.108.8.0/21
91.108.16.0/21
91.108.56.0/22
149.154.160.0/20
185.76.151.0/24
```

### GeoIP 数据格式转换（`convert`）

```bash
$ ./geoip convert -c config.json
2021/08/29 12:11:35 ✅ [v2rayGeoIPDat] geoip.dat --> output/dat
2021/08/29 12:11:35 ✅ [v2rayGeoIPDat] geoip-only-cn-private.dat --> output/dat
2021/08/29 12:11:35 ✅ [v2rayGeoIPDat] geoip-asn.dat --> output/dat
2021/08/29 12:11:35 ✅ [v2rayGeoIPDat] cn.dat --> output/dat
2021/08/29 12:11:35 ✅ [v2rayGeoIPDat] private.dat --> output/dat
2021/08/29 12:11:39 ✅ [ipinfoCountryMMDB] Country.mmdb --> output/ipinfo
2021/08/29 12:11:39 ✅ [maxmindMMDB] Country-maxmind.mmdb --> output/maxmind
2021/08/29 12:11:39 ✅ [maxmindMMDB] Country-only-cn-private.mmdb --> output/maxmind
2021/08/29 12:11:39 ✅ [text] netflix.txt --> output/text
2021/08/29 12:11:39 ✅ [text] telegram.txt --> output/text
2021/08/29 12:11:39 ✅ [text] cn.txt --> output/text
2021/08/29 12:11:39 ✅ [text] cloudflare.txt --> output/text
2021/08/29 12:11:39 ✅ [text] cloudfront.txt --> output/text
2021/08/29 12:11:39 ✅ [text] facebook.txt --> output/text
2021/08/29 12:11:39 ✅ [text] fastly.txt --> output/text
2021/08/29 12:11:45 ✅ [singboxSRS] netflix.txt --> output/srs
2021/08/29 12:11:45 ✅ [singboxSRS] telegram.txt --> output/srs
2021/08/29 12:11:45 ✅ [singboxSRS] cn.txt --> output/srs
2021/08/29 12:11:45 ✅ [singboxSRS] cloudflare.txt --> output/srs
2021/08/29 12:11:45 ✅ [singboxSRS] cloudfront.txt --> output/srs
2021/08/29 12:11:45 ✅ [singboxSRS] facebook.txt --> output/srs
2021/08/29 12:11:45 ✅ [singboxSRS] fastly.txt --> output/srs
2021/08/29 12:11:50 ✅ [mihomoMRS] netflix.txt --> output/mrs
2021/08/29 12:11:50 ✅ [mihomoMRS] telegram.txt --> output/mrs
2021/08/29 12:11:50 ✅ [mihomoMRS] cn.txt --> output/mrs
2021/08/29 12:11:50 ✅ [mihomoMRS] cloudflare.txt --> output/mrs
2021/08/29 12:11:50 ✅ [mihomoMRS] cloudfront.txt --> output/mrs
2021/08/29 12:11:50 ✅ [mihomoMRS] facebook.txt --> output/mrs
2021/08/29 12:11:50 ✅ [mihomoMRS] fastly.txt --> output/mrs
```

### 查找 IP 或 CIDR 所在类别（`lookup`）

可能的返回结果：

- 查询的字符串不是有效的 IP 或 CIDR，返回 `false`
- 查询的 IP 或 CIDR 不存在于任何一个类别中，返回 `false`
- 查询的 IP 或 CIDR 存在于某种格式文件的单个类别中：
  - 若该格式文件只包含一个类别，返回 `true`
  - 若该格式文件包含多个类别，返回匹配的类别名称
- 查询的 IP 或 CIDR 存在于多个类别中，返回以英文逗号分隔的类别名称，如 `au,cloudflare`

```bash
# ================= One-time Mode ================= #

# 从 text 格式的本地文件（只包含一个类别）中查找某个 IP 地址
# lookup IP from local file (with only one list) in text format
$ ./geoip lookup -f text -u ./cn.txt 1.0.1.1
true


# 从 text 格式的本地文件（只包含一个类别）中查找某个 IP 地址
# lookup IP from local file (with only one list) in text format
$ ./geoip lookup -f text -u ./cn.txt 2.2.2.2
false


# 从 text 格式的本地文件（只包含一个类别）中查找某个 CIDR
# lookup CIDR from local file (with only one list) in text format
$ ./geoip lookup -f text -u ./cn.txt 1.0.1.1/24
true


# 从 text 格式的本地文件（只包含一个类别）中查找某个 CIDR
# lookup CIDR from local file (with only one list) in text format
$ ./geoip lookup -f text -u ./cn.txt 1.0.1.1/23
false


# 从 text 格式的远程 URL（只包含一个类别）中查找某个 IP 地址
# lookup IP from remote URL (with only one list) in text format
$ ./geoip lookup -f text -u https://example.com/cn.txt 1.0.1.1
true


# 从 v2rayGeoIPDat 格式的本地文件（只包含一个类别）中查找某个 IP 地址
# lookup IP from local file (with only one list) in v2rayGeoIPDat format
$ ./geoip lookup -f v2rayGeoIPDat -u ./cn.dat 1.0.1.1
true


# 从 v2rayGeoIPDat 格式的本地文件（包含多个类别）中查找某个 IP 地址
# lookup IP from local file (with multiple lists) in v2rayGeoIPDat format
$ ./geoip lookup -f v2rayGeoIPDat -u ./geoip.dat 1.0.1.1
cn


# 从 v2rayGeoIPDat 格式的本地文件（包含多个类别）中查找某个 IP 地址
# lookup IP from local file (with multiple lists) in v2rayGeoIPDat format
$ ./geoip lookup -f v2rayGeoIPDat -u ./geoip.dat 1.0.0.1
au,cloudflare


# 从 v2rayGeoIPDat 格式的远程 URL（包含多个类别）中查找某个 CIDR
# lookup CIDR from remote URL (with multiple lists) in v2rayGeoIPDat format
$ ./geoip lookup -f v2rayGeoIPDat -u https://example.com/geoip.dat 1.0.0.1/24
au,cloudflare




# ================= REPL Mode ================= #

# 从 text 格式的本地文件（只包含一个类别）中查找某个 IP 地址或 CIDR
# lookup IP or CIDR from local file (with only one list) in text format
$ ./geoip lookup -f text -u ./cn.txt
Enter IP or CIDR (type "exit" to quit):
>> 1.0.1.1
true

>> 1.0.1.1/24
true

>> 1.0.1.1/23
false

>> 2.2.2.2
false

>> 2.2.2.2/24
false

>> 300.300.300.300
false

>> 300.300.300.300/24
false

>> exit


# 从 text 格式的远程 URL（只包含一个类别）中查找某个 IP 地址或 CIDR
# lookup IP or CIDR from remote URL (with only one list) in text format
$ ./geoip lookup -f text -u https://example.com/cn.txt
Enter IP or CIDR (type "exit" to quit):
>> 1.0.1.1
true

>> 1.0.1.1/24
true

>> 1.0.1.1/23
false

>> 2.2.2.2
false

>> 2.2.2.2/24
false

>> 300.300.300.300
false

>> 300.300.300.300/24
false

>> exit


# 从 v2rayGeoIPDat 格式的本地文件（只包含一个类别）中查找某个 IP 地址或 CIDR
# lookup IP or CIDR from local file (with only one list) in v2rayGeoIPDat format
$ ./geoip lookup -f v2rayGeoIPDat -u ./cn.dat
Enter IP or CIDR (type "exit" to quit):
>> 1.0.1.1
true

>> 1.0.1.1/24
true

>> 1.0.1.1/23
false

>> 2.2.2.2
false

>> 2.2.2.2/24
false

>> 300.300.300.300
false

>> 300.300.300.300/24
false

>> exit


# 从 v2rayGeoIPDat 格式的远程 URL（包含多个类别）中查找某个 IP 地址或 CIDR
# lookup IP or CIDR from remote URL (with multiple list) in v2rayGeoIPDat format
$ ./geoip lookup -f v2rayGeoIPDat -u https://example.com/geoip.dat
Enter IP or CIDR (type "exit" to quit):
>> 1.0.1.1
cn

>> 1.0.1.1/24
cn

>> 1.0.1.1/23
false

>> 1.0.0.1
au,cloudflare

>> 1.0.0.1/24
au,cloudflare

>> 300.300.300.300
false

>> 300.300.300.300/24
false

>> exit
```

## 使用本项目的项目

- [@Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)
- [@Loyalsoldier/clash-rules](https://github.com/Loyalsoldier/clash-rules)
- [@Loyalsoldier/surge-rules](https://github.com/Loyalsoldier/surge-rules)

## License

[CC-BY-SA-4.0](https://creativecommons.org/licenses/by-sa/4.0/) and [GPL-3.0](https://github.com/Loyalsoldier/geoip/blob/master/LICENSE-GPL)

IP address data powered by [IPinfo](https://ipinfo.io).

## 项目 Star 数增长趋势

[![Stargazers over time](https://starchart.cc/Loyalsoldier/geoip.svg)](https://starchart.cc/Loyalsoldier/geoip)
