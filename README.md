# toolbox 家宽订阅 Worker（优化 + 多客户端自适应版）

> **English summary:** A Cloudflare Worker that builds one adaptive proxy subscription from two sources: your own front-node subscription (`FRONT_SUB`) and residential exits from the VPNGate public server list. The same `/sub` URL serves mihomo (full YAML with residential OpenVPN exits chained behind the front group), sing-box (JSON, front nodes only), or plain subscription links (base64) — picked by client User-Agent or `?format=`. Candidates with a measured ping over 1000 ms are dropped; the rest are ranked by speed, then score, then uptime, and a per-country cap (with a second fill pass) keeps any single country from dominating the list. A last-good cache, keyed per format and effective parameters, covers upstream outages.

一个部署在 Cloudflare Workers 上的订阅拼装器。每次有人拉取订阅时，它现拉两份数据：

- **前置节点**：你自己的订阅（环境变量 `FRONT_SUB`，链接格式），支持 `vless` / `trojan` / `vmess` / `ss` 链接，传输支持 ws / grpc / xhttp / tcp；
- **家宽出口**：VPNGate 公共服务器列表里的 OpenVPN（仅 TCP）服务器，按速度排序、按国家过滤。

## 自适应：一份链接，三种格式

同一个 `/sub` 链接会按客户端的 User-Agent 自动返回不同格式，也可以用 `?format=` 参数强制指定（`format` 优先于 UA 判断）：

| 客户端 | 判定方式 | 拿到的内容 |
| --- | --- | --- |
| mihomo 内核（Clash Verge、ClashMeta、Stash 等） | UA 含 clash / mihomo / stash，或 `?format=mihomo` | **完整版 YAML**：前置节点 + 家宽出口，家宽的 OpenVPN 用 `dialer-proxy` 串在前置组 `⚡ 前置节点` 后面 |
| sing-box 客户端 | UA 含 sing-box / singbox，或 `?format=singbox` | **sing-box JSON**：只有前置节点（转成 outbounds）+ 一个 selector 分组 + dns/route 骨架，可直接导入 |
| 其他客户端（v2rayNG、小火箭、未知 UA） | 默认，或 `?format=links` | **原始链接文本的 base64**：就是前置订阅里抓到的原始链接，不做任何改写 |

⚠️ **家宽出口只有 mihomo 能用**：sing-box 和 Xray 系内核都没有 OpenVPN 出站，没法把 OpenVPN 串在前置后面，所以 sing-box / links 格式只有前置节点。这是内核能力决定的，不是脚本偷懒。

分组结构（mihomo 完整版）：

- `⚡ 前置节点`（url-test）：全部前置节点，自动选最快的当前置；
- `🏠 家宽自动`（fallback）：全部家宽节点，挂了自动换下一个；
- `🏠 家宽节点`（select）：手动挑家宽节点；
- `🚀 节点选择`（select）：总开关，默认走家宽自动。

其他设计：

- 设了 `KEY` 后，所有格式都必须带对 `?key=` 才能拉取，否则返回 404；
- 每次成功拼装都会留一份缓存兜底：万一某次拉不到前置订阅或 VPNGate 列表，会返回上一次的好配置（响应头带 `X-Fallback: last-good`），缓存按格式 + 生效参数指纹分开存（v4），同一参数组合才复用，不会串味；
- 前置节点名自动去重（重名加 `-2`、`-3` 后缀），避免 mihomo 因重名整份拒载；
- ECH 默认跟随原链接：只有链接本身带 `ech` 参数才加 `ech-opts`；设环境变量 `ECH=on` 可强制给所有 TLS 前置节点加上。

## 升级版：优选域名前置（`toolbox_worker_yx.js`）

仓库里另有一份**升级版**脚本 `toolbox_worker_yx.js`，功能与原版完全相同，只多了一步：拼装订阅前，先把一批候选「优选域名」逐个筛活——能解析到 Cloudflare 地址、且 HTTPS 能连通的才算活——再把前置节点逐个换到活着的优选域名上（每个域名按原前置的配置模板各出一份，如 WS / XHTTP 各一条）。这样前置入口不再是订阅里那批静态地址，而是会自己更新的优选域名；客户端的 url-test 再从中挑最快的。

- 候选池内置 23 个社区优选域名（`YX_DOMAINS` 可改），取活着的前 `YX_COUNT` 个（默认 6）；
- 筛选结果缓存 1 小时，拉订阅不会每次现筛；
- 筛选全灭或出错时自动退回原前置，绝不给空订阅；
- `?yx=off`（或环境变量 `YX=off`）可关掉这个功能，行为与原版一致；
- 原版 `toolbox_worker.js` 不受影响，两份可并存，部署哪份用哪份。

## 准备（先备齐这三样）

1. 一个前置节点的订阅链接（链接格式的订阅，里面是 vless/trojan/vmess/ss 链接；链接里已包含 UUID 等信息，不用单独输入）
2. 脚本文件 `toolbox_worker.js`（就在本文件夹里）
3. 一个 Cloudflare 账号

## 部署（每个 Cloudflare 账号做一次）

1. 打开 dash.cloudflare.com 登录，进「Workers & Pages」
2. 点「Create」→「Create Worker」，名字填 `toolbox`（或任何不起眼的名字），点 Deploy 先把空壳建出来
3. 进这个 Worker →「Edit code」，全选删掉默认代码，把 `toolbox_worker.js` 的内容整段粘贴进去，点 Deploy
4. 进「Settings」→「Variables」（变量），添加下面表格里的变量（至少 `FRONT_SUB` 和 `KEY`），保存后如果提示重新部署，再点一次 Deploy
5. 回到 Worker 概览页，记下它的地址：`https://toolbox.<你的子域名>.workers.dev`
6. 验证：浏览器打开 `https://toolbox.<你的子域名>.workers.dev/sub?key=<你设的KEY>`
   - 浏览器 UA 不是代理客户端，会走到 links 格式：看到一段 base64 = 正常（解开就是前置链接）；
   - 想直接验完整版：打开 `https://toolbox.<你的子域名>.workers.dev/sub?key=<你设的KEY>&format=mihomo`，看到一大段 YAML、里面有「🏠 XX-家宽」节点 = 成功；
   - 不带 `?key=` 打开返回 404 = 密钥生效。

## 环境变量

| 变量 | 必填 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `FRONT_SUB` | 是 | 空 | 前置节点订阅链接（完整粘贴）。也可以用请求参数 `?front=` 临时覆盖 |
| `KEY` | 建议 | 空 | 订阅密钥，自己定一串随机字符（例如 16 位字母数字），记好。不设则任何人拿到 Worker 地址都能拉 |
| `COUNTRIES` | 否 | `JP,KR,US,SG,TW,HK,GB,DE,FR,CA,AU` | 只取这些国家的家宽，逗号分隔；填 `all` 表示不过滤。过滤后不足 10 个时自动回退到全量列表 |
| `FRONT_LIMIT` | 否 | `60` | 最多取多少个前置节点 |
| `HOME_LIMIT` | 否 | `40` | 最多取多少个家宽节点（先剔除实测 ping 超过 1000ms 的；每个国家先封顶 max(5, 上限/3)，名额不够再第二轮补满） |
| `ECH` | 否 | 关 | 填 `on` 时强制给所有 TLS 前置节点加 `ech-opts`；不填则只有原链接自带 `ech` 参数时才加 |

请求参数也可以临时覆盖：`?front=`、`?front_limit=`、`?home_limit=`、`?countries=`、`?format=`（`mihomo` / `singbox` / `links`）。

## 日常使用

- **mihomo 客户端**（Clash Verge 等，内核必须是 mihomo 1.19.25 以上，OpenVPN 节点类型是这个版本后才有的）：新建订阅，地址填带 key 的完整链接，保存；以后点「更新订阅」即可，Worker 会现拉最新数据现拼一份。使用时在「🚀 节点选择」里选「🏠 家宽自动」（默认就是它，挂了自动换下一个）；想手动挑节点就去「🏠 家宽节点」里选。
- **sing-box 客户端**：同一条链接直接添加为订阅/配置即可，客户端 UA 会让 Worker 返回 JSON。注意这份配置只有前置节点，没有家宽。
- **v2rayNG / 小火箭等**：同一条链接按普通订阅添加即可，返回的是前置节点的原始链接（base64），同样没有家宽。

## 换节点 / 换账号

- 换前置节点：只改 `FRONT_SUB` 变量的值为新订阅链接，保存即可，其他什么都不用动。
- 换另一个 Cloudflare 账号用：重复上面部署 1–6 步，脚本文件是通用的。

## 注意

- **家宽只有 mihomo 完整版有**，其他格式只有前置节点（见上方自适应表格），别拿 sing-box 导入后找不到家宽来问。
- `KEY` 忘了：进变量列表里能看到，或者改一个新的；改了之后客户端订阅地址里的 key 要同步改。
- 带 key 的完整链接只发给信任的人，拿到链接的人就能用这条家宽通道。
- VPNGate 是志愿者提供的公共服务器，质量和在线率随缘：脚本已按速度排序并只取 TCP 配置（UDP 无法串在前置后面），家宽组也是 fallback 自动切换，但偶尔整批不可用时只能等列表刷新。
- 家宽节点的证书材料（ca/cert/key）取自列表中第一个证书齐全的服务器（VPNGate 各服务器共用同一套），用 YAML 锚点共享、不会重复塞进每个节点；若某批列表证书不齐，脚本会跳过家宽而不是拼出一份坏配置。
