# TokenHive TEE 接口文档（外部接入）

版本：2026-09-16

本文档面向**外部公司/团队接入 TokenHive TEE**：说明 TEE 暴露了哪些接口、线上字节格式、回执如何验签、凭证如何被约束，以及接入时必须做对的校验。所有字段、键号、错误语义均以代码实现为准。

---

## 0. 读者与三种接入角色

| 角色 | 你要做什么 | 你关心的章节 |
|---|---|---|
| **调用方**（自建 Hub / 平台方，直接调用 TEE） | 构造 JobSpec，POST `/v1/execute`，或开会话 `/v1/session`；接收流式字节与回执 | 第 2–8、11 章 |
| **Provider（卖家）** | 把自己的 AI 服务 token 交给平台；关心 token 被用在哪些接口、如何审计 | 第 7、10 章 |
| **Provider Agent（出口代理）** | 在自己网络上跑出口代理进程，让 TEE 经你的网络出口访问 AI 服务商 | 第 10.3 节 |

**不属于本文档**：Hub 面向终端用户的 OpenAI 兼容 API（`/v1/chat/completions`、`/v1/responses`、`/v1/messages`）。那是 Hub 侧接口，见第 12 章的说明。

### 术语

- **TEE**：执行环境。**不持久化任何 Provider 凭证**；每个作业随 JobSpec 携带一份用 TEE 公钥加密的凭证信封，TEE 在飞地内按作业解密、注入请求，执行完即丢弃。它发起真实上游请求、签发执行回执，但**不理解业务语义**：不解析 JSON、不知道模型、不定价。
- **Hub**：业务侧。调度、定价、配额、账本、回执存储都在 Hub。本文档的"调用方"通常就是 Hub。
- **Job / JobSpec**：Hub 交给 TEE 的一次执行请求描述（第 4 章）。
- **Receipt（回执）**：TEE 对"这次交换确实发生、字节就是这些"的签名证明（第 7 章）。
- **ProviderSeq**：TEE 为每个 Provider 维护的单调序号，签进回执（键 18）。序号缺口 = 有执行被隐藏。
- **canonical CBOR**：所有进入哈希/签名的结构都用确定性 CBOR 编码（第 3 章）。

---

## 1. 端点总览

| 端点 | 方法 | 用途 | 请求 Content-Type | 响应 |
|---|---|---|---|---|
| `/v1/execute` | POST | 一次性执行：TEE 用 Provider 凭证发一次上游请求，流式回传字节，末尾给回执 | `application/cbor` | `text/event-stream`（chunk 帧 + `failure`/`receipt`/`error` 帧） |
| `/v1/session` | GET（WebSocket Upgrade） | 长会话（Realtime 类）：Upgrade 后双向透传字节，结束时给会话回执 | — | WebSocket：Binary 帧透传，Text 帧为控制/回执 |
| `/v1/credential-key` | GET | **凭证平面**：发布 TEE 的收件公钥（InboxKey 公钥半），供 Provider Agent 拉取后用其加密自己的 token | — | `application/json`（`key_id` + `public_key`，base64） |

**凭证平面说明**：这是 TEE 上唯一与凭证相关的端点，**只发布公钥**。TEE 不提供任何查询/写入凭证的端点——它根本没有保存凭证的地方。登录的 Agent（经 Hub 的 AgentGate）拿到此公钥后把 token 加密成信封，Hub 只中转这个密文信封并存入自己的凭证库，再随每次作业上报给 TEE；只有 TEE 手里的私钥能解开（详见 7.4）。

**监听地址**：由部署方决定。本地仿真默认 `127.0.0.1:18090`（`cmd/tee -addr`），真实部署以交付的部署配置为准。

**传输与鉴权现状**（重要，接前请确认）：

| 通道 | 现状 |
|---|---|
| Hub → TEE | **当前无应用层鉴权**。生产环境应在**部署层启用 mTLS**（TEE 侧 `platform/sevsnp` 适配器提供 `ServerTLSConfig()`）；代码内 `tee.Config.SubmitterVerifier` 是可选钩子，用于将来加应用级 Hub 身份校验，默认不启用。 |
| TEE → AI 服务商 | TLS ≥ 1.2，**ALPN 锁定 `http/1.1`**（显式连接模型的前提，第 9 章） |

---

## 2. 编码规则（canonical CBOR）

所有进入哈希或签名的结构（JobSpec、Receipt、Policy）都用**确定性 CBOR**（RFC 8949 §4.2.1 核心确定性编码）：

1. 整数与长度用**最短形式**；
2. map 的**键按其编码字节排序**；
3. **绝不产生不定长（indefinite-length）项**；
4. 结构一律用**整数键**（`cbor:"1,keyasint"`），而非字段名——因此字段改名不影响线上格式。

**解码方必须拒绝非 canonical 编码**。否则同一份逻辑内容会算出不同哈希，验签必然失败（这是设计上的防篡改手段，不是苛刻要求）。

### 2.1 各语言的对接方式

- **Go 接入方**：直接 import 非 internal 包并使用其方法，无需自己实现编码器：
  - `tee`：`ExecuteRequest.EncodeCanonical()`、`DecodeExecuteRequest()`、`SessionRequest.EncodeCanonical()`、`DecodeReceiptFrame()`、常量 `ExecuteContentType` / `EventReceipt` / `EventError`
  - `jobs`：`Spec.EncodeCanonical()`、`Spec.Hash()`、`HashBody()`
  - `proof`：`Verify()`、`SignedReceipt`
  - `policy`：`Policy` / `Set`（仅当你也运行 TEE 侧）
- **非 Go 接入方**：`internal/canonical` 是 Go internal 包，外部**无法导入**。请按上述四条规则用你语言的 CBOR 库实现确定性编码（例如 Go 的 `fxamacker/cbor` 用 `CoreDetEncodingOptions`；其它语言需配置"最短长度 + 键排序 + 禁用不定长"）。

### 2.2 域分隔哈希常量

同样的字节在不同语境下必须得到不同摘要，所以每个哈希都带域前缀：

| 域 | 常量值 |
|---|---|
| JobSpec 哈希 | `TokenHive.JobSpec.v1` |
| 请求体哈希（BodyHash） | `TokenHive.RequestBody.v1` |
| 执行回执签名 | `TokenHive.ExecutionReceipt.v1` |
| Policy 哈希 | `TokenHive.Policy.v1` |
| Policy 集合哈希（部署绑定） | `TokenHive.PolicySet.v1` |

---

## 3. JobSpec 字段（`jobs.Spec`）

JobSpec 描述"用某个 Provider 的凭证，向某处发一个什么样的请求"。

| 键 | 字段 | 类型 | 约束 | 说明 |
|---|---|---|---|---|
| 1 | `Version` | uint32 | 必须 = `1`（`jobs.VersionV1`） | 唯一接受的版本 |
| 2 | `JobID` | bytes | **恰好 16 字节** | 每次请求随机生成，回执原样带回 |
| 3 | `Provider` | string | `[a-z0-9_-]`，≤ 64 | **卖家 Agent 的身份**（一个 Agent 一个名字、一把 key），与上游无关；Hub 在 /v1/agent 已鉴权该名字，TEE 不再查表。它同时是回执归属、单调序号与 relay 配对的键 |
| 4 | `Method` | string | `GET`/`POST`/`PUT`/`PATCH`/`DELETE` | **不支持 HEAD**（无响应体可证明） |
| 5 | `Host` | string | `host:port`，≤ 253，不含 `/`、`@`、`?` 与空白 | 不接受 scheme / path / userinfo，防止传入外部可控 URL。端口省略时 Policy 按 :443 比对，但实际拨号需要显式端口——无端口的作业只能在拨号阶段以 `failed` 回执收场 |
| 6 | `Path` | string | 以 `/` 开头，≤ 2048，不含 `.` / `..` 段与空白 | 必须为绝对路径 |
| 7 | `Query` | string | ≤ 4096 | **不含前导 `?`**（TEE 拼接时补上） |
| 8 | `Headers` | map[string]string | ≤ 32 项；见 3.1 禁止头 | 调用方可设的业务头 |
| 9 | `BodyHash` | bytes | **恰好 32 字节** | `sha256("TokenHive.RequestBody.v1" ‖ body)`。会话类作业 body 必须为空，即对空串取哈希 |
| 10 | `Nonce` | bytes | 8–64 字节 | 让同一内容的不同作业产生不同 JobSpecHash |
| 11 | `ExpiresAt` | int64 | > 0 | Unix 秒。**`now >= ExpiresAt` 即已失效**（含端点） |
| 12 | `MaxResponseBytes` | uint64 | > 0 | 若作业值超过 Policy 限额，作业被**直接拒绝**（见 7.3 第 9 步），不会静默截断；允许的作业生效值即作业值 |
| 13 | `Stream` | bool | — | 期望流式响应 |
| 14 | `Session` | bool | — | 会话类作业（走 Upgrade）。**body 必须为空**（握手没有载荷） |
| 15 | `Credential` | bytes | 可选（见 7.4） | **canonical CBOR 编码的凭证信封** `Envelope`（X25519 混合加密，密封到 TEE 收件公钥）。由 Provider Agent 加密、Hub 中转密文、随每个作业上报；TEE 解密其中 `Secret{Token, Header, Scheme}` 并注入请求。**不带 Credential 的作业会被拒**（`job carries no credential: provider "…"`）；若该 Provider 的上游无需鉴权，则信封内 `Header` 为空即可（见 7.4） |

### 3.1 TEE 独占的请求头（调用方不得设置）

以下头由 TEE 生成/重建，JobSpec 里出现即被拒绝（`ErrInvalidHeaders: "<name>" is controlled by the TEE`）：

```
authorization, host, content-length, transfer-encoding,
connection, proxy-authorization, te, upgrade
```

原因：凭证注入、请求分帧、连接语义都归 TEE 管；这些头可被用来夹带第二个请求或泄露/篡改凭证。

### 3.1.1 请求头怎么落到网线上

TEE 自己写 HTTP/1.1 请求头，不经过标准库的 `http.Transport`。写法按目标主机分三种：

- **Google 主机（`*.googleapis.com`）**：照 Go `net/http` 的写法，和 Antigravity CLI 抓包逐字节一致。
  - 顺序：`Host`、`User-Agent`、`Content-Length`，其余头按规范名排序，最后是 `Accept-Encoding: gzip`。
  - 头名写成规范形式（`Content-Type`）。`Host` 不带 `:443`。不发 `Connection`。
  - 调用方没给 `User-Agent` 时写 `Go-http-client/1.1`；给了空值就不写。
  - 没有请求体时，只有 POST、PUT、PATCH 带 `Content-Length: 0`。
  - 上游回 `Content-Encoding: gzip` 时，TEE 先解压再交给 Hub。`MaxResponseBytes` 和回执的 `StreamHash` 都按解压后的字节算，和 Hub 收到的一致；`Content-Encoding`、`Content-Length` 不再出现在响应头里。
- **chatgpt.com**：照 Codex（Rust reqwest）内置 `openai` provider 走 HTTPS 时的写法。Codex 0.174.0 的 HTTPS 抓包用的是关掉 WebSocket 的自定义 provider，头的顺序和抓包一致（只少了 `cookie`，TEE 没有）；内置 provider 多出的三项按 codex-rs 源码放：
  - `version` 是内置 provider 唯一的固定头，provider 的头排在最前。
  - `x-codex-routing-hint` 只在 ChatGPT 登录、内置 provider 时发，紧跟 `x-openai-internal-codex-responses-lite`。
  - 同样条件下请求体用 zstd 压缩（`enable_request_compression` 默认开启），`content-encoding` 在压缩时加入，排在 Codex 设置的所有头之后。
  - 头名全部小写。先按 Codex 加入的顺序写已知的头：`version`、`x-codex-exclude-stream-fields`、`x-codex-exclude`、`x-codex-beta-features`、`x-codex-turn-state`、`x-codex-window-id`、`x-codex-turn-metadata`、`x-codex-parent-thread-id`、`x-openai-subagent`、`x-openai-internal-codex-responses-lite`、`x-codex-routing-hint`、`x-codex-installation-id`、`x-client-request-id`、`session-id`、`thread-id`、`accept`、`content-type`、`authorization`、`chatgpt-account-id`、`originator`、`user-agent`、`content-encoding`。
  - Codex 不发的头按名称排序，接在 `content-encoding` 后面。
  - 最后是 `accept-encoding: zstd,gzip`、`host`（不带 `:443`）和 `content-length`。不发 `Connection`。没有请求体时，同样只有 POST、PUT、PATCH 带 `content-length: 0`。
  - 上游回 `Content-Encoding: zstd` 或 `gzip` 时，TEE 解压后再交给 Hub，规则同上。zstd 解码最多占用 64 MiB 内存。
- **其他主机**：`Host`、`Connection: keep-alive`、调用方的头和注入的凭证（顺序不固定，头名照作业里的写法）、`Content-Length`。不发 `Accept-Encoding`，上游自行压缩的响应原样转发。

### 3.2 关于"模型"

TEE **不感知模型**：JobSpec 无模型字段，回执也不含模型。模型→价格的映射由 Hub 侧维护（卖家报价表），因此**回执不能证明"用了哪个模型"**，只能证明"发生了这次字节交换、多少字节、什么完成状态"。若你的业务需要价格审计，请在 Hub 侧留痕。

### 3.3 OpenAI Platform API Key 接入

内置策略 `policy/whitelist.json` 允许 `api.openai.com:443` 上的以下调用：

| 方法与路径 | 用途 | 流式响应 |
|---|---|---|
| `POST /v1/responses` | Responses 推理 | 允许 |
| `POST /v1/chat/completions` | Chat Completions 推理 | 允许 |
| `GET /v1/models` | 查询该凭据可用的模型 | 不允许 |
| `GET /v1/models/{model}` | 查询单个模型信息 | 不允许 |

路径按现有的**段前缀**规则匹配：`/v1/models` 也覆盖非空子路径；它不是精确到上述两个模型查询路径的匹配。模型查询规则不允许任何 query 参数，且只允许 `GET`，不放行删除模型、账单、项目管理或 API Key 管理接口。

API Key 继续走现有密封凭据链路：卖家 Agent 将 `Secret{Token: <API Key>, Header: "authorization", Scheme: "Bearer"}` 密封到 TEE 收件公钥，Hub 只转发信封；TEE 解密后注入 `Authorization: Bearer <API Key>`。不要把 Key 放入 `JobSpec.Headers`；调用方设置 `Authorization` 仍会被拒绝。

需要指定组织／项目时，`JobSpec.Headers` 可携带 `OpenAI-Organization` 和 `OpenAI-Project`。两者均可省略；TEE 只校验头名是否允许并原样转发，组织／项目访问权限由 OpenAI 校验。若市场需要将卖家额度绑定到特定组织／项目，Hub 应按卖家登记信息构造这些头。策略的 hosts、路径规则和请求头是全局集合，本次新增的规则与请求头同样适用于其他已允许的 host，不构成按 host 隔离的权限。

这只补齐 TEE 的出口策略；Hive／Bee 仍需实现官方 API Key 的登记、凭据密封、路由和额度／价格处理。TEE 不查询或承诺 Key 的剩余额度。

**部署**：白名单被嵌入测量 bundle，修改后必须重建并部署 TEE，记录新的 `Policy.Hash()` 和应用身份；`Policy.Hash()` 使用协议定义的 canonical CBOR 与域分离，不能用 JSON 文件的 SHA-256 代替。Hive 应升级固定的 TEE 依赖以加载同一白名单，并将 `HIVE_TEE_EXPECTED_APP` 更新为新镜像的可信应用身份；验证端也应使用对应的新身份。发布记录中保留旧身份与策略哈希的关联，供历史回执核验。

官方协议参考：[鉴权与组织／项目请求头](https://developers.openai.com/api/reference/overview#authentication)、[模型列表](https://developers.openai.com/api/reference/resources/models/methods/list)。

### 3.4 ChatGPT 订阅生图

内置策略允许 `chatgpt.com:443` 上的 `POST /backend-api/codex/images/generations`，供 Hive 出售订阅账号的生图（tokhive/hive ADR 0060）。请求是普通 JSON（不压缩），例如 `{"model":"gpt-image-2-codex","prompt":...}`；上游一次性回一个 JSON 对象，图片以 `b64_json` 内联，约 700 KB。规则不允许流式响应，也不允许任何 query 参数；请求头沿用 `/backend-api/codex/responses` 已允许的 Codex 头（`content-type`、`accept`、`user-agent`、`chatgpt-account-id`、`originator`、`version`），未新增请求头。和其他规则一样，它按段前缀匹配，且对所有已允许的 host 生效。部署要求同 3.3：策略哈希随之改变，须先发 staging 再发 production（ADR 0001）。

同样允许 `POST /backend-api/codex/images/edits`，供带参考图的生图（tokhive/hive ADR 0064）。请求体多一个 `images` 数组，每项是 `{"image_url":"data:..."}`，参考图以 base64 内联，因此请求可达数 MB；响应形状、请求头和限制与上一条相同。

---

## 4. `POST /v1/execute` 协议

### 4.1 请求

```
POST /v1/execute HTTP/1.1
Content-Type: application/cbor

<canonical CBOR of ExecuteRequest>
```

```cbor
ExecuteRequest = {
  1: Spec   ; jobs.Spec，见第 3 章
  2: Body   ; bytes，TEE 原样发给上游的请求体（必须与 Spec.BodyHash 一致）
}
```

TEE 的校验顺序（与 `tee.Service.Execute` 一致）。**除第 1 步外**，任一步失败 → `event: error` 帧，**不签发回执、不消耗 ProviderSeq**：

1. **HTTP 层**：SSE 尚未开始，拒绝直接以非 200 状态和纯文本返回，**不会出现 SSE `error` 帧**——调用方须把"非 200"也视为拒绝。依次检查：
   - 整个 CBOR 请求超过 52 MiB（`tee.MaxExecuteBody`）→ **HTTP 413**
   - 在途请求体的内存预算不足 → **HTTP 503**，带响应头 `X-TokenHive-Busy: 1`（`tee.BusyHeader`），见 4.4
   - 解码 canonical CBOR 失败 → **HTTP 400**（`decode request: ...`）
2. `SubmitterVerifier`（可选钩子，部署方未启用则跳过）——注意它**最先执行**，先于一切作业校验，而非在 Policy 之后
3. `Spec.ValidateAt(now)`：结构 + 过期
4. `Spec.MatchesBody(body)`：请求体与 BodyHash 不符则拒
5. Policy 授权（第 7 章）
6. 请求体大小 > `Policy.Limits.MaxBodyBytes` 则拒
7. 凭证打开：解密作业携带的 `Credential` 信封（JobSpec 键 15）。缺失 / 打不开 / 密钥 ID 不匹配 / 信封绑定到别的 Provider / `Secret` 非法，均拒；见第 7.4 节与第 14 章
8. 分配 ProviderSeq——唯一的状态变更，放最后，保证被拒作业永不留下序号空洞

### 4.2 响应（`text/event-stream`）

四类帧，顺序固定：`start`（有响应时才有）→ chunk 若干 → `failure`（失败时才有）→ `receipt`。

**(a) 数据帧（chunk）**——上游响应体的原始字节切片：

```
data: <line1>\n
data: <line2>\n
\n
```

分帧规则（对接时必须精确实现，否则回执流哈希校验必失败）：

- 一个 chunk 内部若含 `\n`，按行拆成多个 `data:` 行；chunk 结束写**一个空行**；
- `data:` 后**固定一个空格**，读取端**只去掉这一个空格**：前导空格是载荷的一部分，不能多删；
- **尾部空白是载荷**，不得 trim；
- **空 chunk 也要算一次**（心跳/空写计入 ChunkCount 与流哈希），不得跳过。

**(b) 失败原因帧（诊断，可选）**——仅在这次执行没有完整结束时出现，紧挨着它所描述的那条回执之前：

```
event: failure
data: {"class":"dial_failed","stage":"dial","cold":true}

```

`stage`、`cold` 可省略。`class` 是封闭集合，语义见下表。

| `class` | 什么时候是这个值 | TEE 实际遇到的事 |
| --- | --- | --- |
| `request_timeout` | TEE 自己的 `Request.Timeout` 到期 | 不是上游停了，是 TEE 不等了 |
| `caller_gone` | 向 Hub 写 chunk 失败（包括 Hub 连续 2 分钟不读），或交换的 context 被取消 | Hub 或买家不再接收 |
| `response_too_large` | 触达作业的 `MaxResponseBytes` | Hub 自己设的上限 |
| `dial_failed` | 到 Provider 的流没建立起来（隧道断、Agent 未接入、拨号超时） | 字节一个都没发出去 |
| `tls_handshake_failed` | 到上游的 TLS 握手失败 | 上游证书，或本 enclave 的信任库 |
| `upstream_closed` | 状态行之前或正文中途连接结束 | 上游关了、路上断了，或 Hub 没能把流接到 Agent（流被直接关闭） |
| `read_timeout` | 读超时，且不是 `Request.Timeout` 造成的 | 某个内层时钟到期 |
| `other` | 以上都不是 | 本版本无法归类 |

`stage` 取计量阶段的名字（`dial` / `tls` / `write` / `ttfb` / `body` / `acquire`），是区分"从没打开过流"和"流开了但一直没数据"的唯一依据——这两种从外面看都是"没有响应"。

> **这一帧不签名，也不进回执。** 回执字段一旦被签名覆盖就冻结了，而这套分类还在积累；今天也没有任何结算依赖它。它走的是同一条经过远程证明的 TLS 连接，来源和回执一样是那个被度量的 enclave，区别只是它不是可携带的证据。哪天要按原因结算，再加回执字段——到那时该签哪些类比现在清楚。
>
> 读不懂这一帧（字段不认识、JSON 坏了）应当当作"没有诊断"，不要让一次收据完好的执行因此失败。缺失这一帧 = 执行完整结束。

**(c) 回执帧（终止，执行路径）**：

```
event: receipt
data: <base64( canonical SignedReceipt )>

```

**(d) 错误帧（终止，拒绝路径）**：

```
event: error
data: <原因文本（单行）>

```

> 回执帧与错误帧**必须区分**：错误帧表示 TEE 拒绝或内部失败，**永不伴随回执**。写线上前的拒绝（第 4.1 节第 2–8 步）无回执、无 ProviderSeq 消耗；极少数写线后的内部故障（如 `sign receipt: ...`）会消耗序号却无回执交付——按 ProviderSeq 语义这是"留洞"而非"隐藏"（见第 10.1 节），调用方不应据此计费。把"没有回执帧"和"错误帧"当成一回事会丢掉原因。

### 4.3 调用方必须做的校验

1. 收集所有 chunk（按 4.2 规则还原字节，不 trim）；
2. 若出现 `failure` 帧，记下 `class`／`stage`／`cold`（诊断，见 4.2(b)）；
3. 解析 `receipt` 帧 → `SignedReceipt`；
4. `proof.Verify(signed, opts)`（第 8 章）；
5. `signed.Receipt.MatchesStream(chunks)`——校验回执的 StreamHash 覆盖的就是你收到的字节。**这一步不能省**：它是"Hub 交给用户的字节 == TEE 见证的字节"的唯一保证。

### 4.4 内存不足时的 503

TEE 把整个请求读进内存，并一直持有到执行结束。为了不让少量大请求耗尽飞地内存，一个进程同时持有的请求体有总预算（默认 1024 MiB，`TEE_REQUEST_MEMORY_MIB` 可调）：

- 读取之前按 `Content-Length` 预留，执行结束、失败或调用方断开时归还。调用方不断开、但连续 2 分钟不读响应时，TEE 会断开这条响应并归还，此时调用方拿不到回执。没有 `Content-Length` 时先按 52 MiB 预留，读完后改为实际大小，所以调用方应始终带上长度。
- 所有请求都计入预算。其中 64 MiB 只留给 1 MiB 以内的请求，大请求占满其余部分时，小请求照常执行；只有小请求自己把剩下的预算也用完时，才会被拒绝。
- 预留不下时回 503 并带 `X-TokenHive-Busy: 1`。此时没有读取作业、打开凭证、分配 ProviderSeq 或联系上游，**同一作业可以稍后重试**。换连接或换 Provider 都没有用，因为满的是 TEE 本身。
- 它与 `X-TokenHive-Epoch-Retired: 1` 的 503 不同：后者换一条新连接立即重试即可。两个头都没有的 503 不能假定作业未执行。
- 应答可能在请求体还没发完时到达，调用方要能处理提前应答。

---

## 5. `GET /v1/session` 协议（长会话）

用于 Realtime 一类需要长连接双向流的场景。TEE 不解析 WebSocket 帧内容，只**搬运、计量、摘要**字节。

### 5.1 握手

1. 客户端发起 WebSocket Upgrade（服务端**不校验 Origin**）；
2. 客户端发送**第一条 Binary 帧** = canonical `SessionRequest`：

```cbor
SessionRequest = {
  1: Spec   ; Spec.Session = true，Body 必须为空
  2: Body   ; 空
}
```

3. TEE 校验（同 4.1）后回复：
   - 成功：Text `{"ok":true}`；上游在 Upgrade 响应中选定了子协议时附加 `"subprotocol":"<值>"`
   - 失败：Text `{"error":"<原因>"}`（例如 `{"error":"first frame must be binary"}`）

首帧读取超时 **30 秒**；成功握手后该超时解除。

**子协议（`Sec-WebSocket-Protocol`）**：`Spec.Headers` 可携带该头（部署白名单允许），TEE 原样写入上游 Upgrade；TEE 校验上游必须返回 `101`、`Connection: Upgrade`、正确的 `Sec-WebSocket-Accept`，并拒绝协商任何扩展。上游选定的子协议通过 ack 的 `subprotocol` 字段回报，Hub 据此与用户侧协商的结果核对；两者不一致时会话在字节移动前被拒绝。TEE 自身不解释子协议的含义，只负责搬运和回报。

**上游路径**：Upgrade 的目标路径来自 `Spec.Path`（通常是部署配置的 `/v1/realtime`，Hub 可用 `-session-upstream-path` 改写），不是 TEE 内置的固定路径。

### 5.2 透传

- **上行**：客户端 Binary 帧 → 上游隧道；
- **下行**：上游字节 → 客户端 Binary 帧；
- 非 Binary 帧（ping/pong 等控制帧）由库自行处理，TEE 不转发业务内容。

### 5.3 收尾

上游流结束（干净 EOF、达到上限，或 TEE 因空闲/签名截止主动拆除）后，TEE 签发**会话回执**，作为**最后一条 Text 消息**发送，然后关闭 WebSocket：

```json
{"receipt":"<base64( canonical SignedReceipt )>"}
```

异常时为 `{"error":"sign session receipt: ..."}`。客户端应把"最后一条 Text 消息"视为会话回执。

### 5.4 会话生命周期

- 会话**没有总时长上限**——只有**空闲**会终止：任意方向**静默超过 5 分钟**（`SessionIdleTimeout`）TEE 拆除上游隧道。空闲计时由任一方向成功转发的字节重置（Hub 的周期 ping 也算上行字节）。
- 空闲拆除**不丢弃收据**：TEE 先标记 `truncated` 再关闭上游隧道，由下行泵签发回执（`Completion=truncated`，不计费），之后才关闭会话 WebSocket。
- 因此：长时间"安静但存活"的会话不会死；对端消失导致的僵死连接会被回收，且回收本身仍留下可审计的回执。

---

## 6. 回执结构（`proof.SignedReceipt`）

```
SignedReceipt = {
  1: Receipt              ; 被签名的执行事实
  2: platform.Signature   ; 由回执内嵌的已证明公钥签发，域 TokenHive.ExecutionReceipt.v1
}
```

### 6.1 `Receipt` 字段

| 键 | 字段 | 说明 |
|---|---|---|
| 1 | Version | 固定 1 |
| 2 | JobID | 原样回显作业的 16 字节 |
| 3 | JobSpecHash | `sha256("TokenHive.JobSpec.v1" ‖ canonical(Spec))` |
| 4 | Provider | 提供者标识 |
| 5 | Method | 实际方法 |
| 6 | Host | 实际主机 |
| 7 | Path | 实际路径 |
| 8 | StatusCode | **上游真实状态码**（401/429/500 都照实签）；会话回执固定为 101（升级成功） |
| 9 | StreamHash | 流式摘要：覆盖所有 chunk 与其顺序 |
| 10 | ChunkCount | chunk 个数（含空 chunk） |
| 11 | ResponseBytes | 响应字节数 |
| 12 | Completion | 1=complete / 2=truncated / 3=failed |
| 13 | StartedAt | Unix 秒 |
| 14 | FinishedAt | Unix 秒（≥ StartedAt） |
| 15 | Attestation | 证明引用（见 6.2），通常内联 |
| 16 | PolicyHash | 本次授权所依据的 Policy 哈希 |
| 17 | RequestBytes | 实际写入上游的请求字节数 |
| 18 | ProviderSeq | **Provider 单调序号**，审计连续性的关键 |

**Completion 语义**：

| 值 | 含义 | 是否计费 |
|---|---|---|
| 1 `complete` | 上游正常结束 | 仅当 StatusCode 为 2xx 时计费；会话回执（101、正常结束）亦计费 |
| 2 `truncated` | 达到 `MaxResponseBytes` 上限，或上游中途断连 | 不计费 |
| 3 `failed` | 请求从未产生可用响应 | 不计费 |

> 失败也会被签发回执——这正是调用方能证明"我没收到该付钱的东西"的依据。

### 6.2 `Attestation`（证明引用）

| 键 | 字段 | 说明 |
|---|---|---|
| 1 | Platform | `simulated`（本地仿真）、`aws-sev-snp`（AWS SEV-SNP 机密虚拟机）；`alicloud`（阿里云）、`tencent`（腾讯云）为预留骨架，未来可能支持 |
| 2 | AttestationType | 证明格式标签；仿真为 `sim-software` |
| 3 | ApplicationID | 飞地镜像标识；仿真为 `tokenhive-sim@v1` |
| 4 | KeyID | 公钥指纹（32 字节） |
| 5 | PublicKeyDER | 已证明的签名公钥 |
| 6 | EvidenceHash | 证明字节的 sha256 |
| 7 | Evidence | 证明字节本身（**可缺省**，见 6.3） |

仿真证据为 JSON，形如：

```json
{
  "version": 1,
  "measurement": "0000…dead",
  "host_data": "tokenhive-simulation",
  "debug": false,
  "policy": "NO_DEBUG,NO_MIGRATE",
  "policy_hash": "e488c28b…"
}
```

其中 `policy_hash` 是**部署白名单的哈希**（第 7.1 节）：它让回执能证明"这个飞地装的就是这份白名单"，而不只是"可信镜像跑过"。（不要与同一 JSON 里的 SNP `policy` 字段混淆——那是 guest policy，与本白名单无关。）

### 6.3 内联证据 vs 证据取回

- 本地仿真默认**内联证据**（`cmd/tee -evidence=true`），回执自包含、可离线验签。
- 生产可关闭内联以压缩回执，此时验证方需按 `EvidenceHash` 从证据服务取回证据。**该证据取回接口属于部署侧待补项**（上线前必须提供），否则关闭内联后回执无法离线验证。

---

## 7. Policy：凭证被允许用在哪

### 7.1 谁定义、如何生效

- 全部署**只有一份** Policy，是部署方的，不是每个 Provider 一份、也不由 Provider 声明。它随 TEE 被测 bundle 一起打包加载：`pack.sh` 把 `SNP_POLICY_DIR` 的 `policy.cbor` 烤进被测 bundle 的 `./policy/`，loader 解包到 `/run/bundle`，运行在里面的进程（tee、hub）按同一条规则取用它——显式 `-policy-dir`/`TEE_POLICY_DIR` 若给出就必须装着 `policy.cbor`，缺失在任何模式下都是启动错误（绝不静默回落到另一份白名单）；未显式配置时取 bundle 里的 `./policy`，再没有才落到 `TOKENHIVE_SIM_DIR`（`shared.ResolvePolicyDir`）。本地仿真没有 bundle，于是走最后一条：`EnsureDefaults` 在状态目录里生成 `policy.cbor`。宽松只属于仿真：sevsnp 平台上白名单是**强制**的，bundle 里没有 `policy.cbor`，TEE 直接 `log.Fatalf` 拒绝启动，绝不回退到默认文档；且 sevsnp 下显式目录只能**复述**被测字节（逐字节一致才放行），内容不一致同样拒绝启动——飞地执行的必须恰好是 attestation 覆盖的那份，覆盖不能替代度量。bundle 外的 Hub（跨主机部署时跑在普通主机上）由 `crosshost.sh deploy` 收到同一份 `policy.cbor` 并以 `-policy-dir` 指向它，这样 hub 的准入与 `/v1/policies` 与 TEE 执行的是**同一份、且被 `SNP_APP_HASH` 覆盖的字节**。这条不变量由 `crosshost.sh` 保证、而非仅靠约定：`up` 记录的 `app_hash` 取自所启动镜像自带的 `snp-app` 标签（即该镜像内嵌 bundle 的摘要），`deploy` 按这个摘要从 `bin/bundles/<sha256>.tar` 取回**那一版**的白名单，取不到就拒绝部署——所以 hub 拿到的永远是被测应用里那一份，而不是「当前构建」那一份。
- **写下来的是一份 JSON 文档**：白名单以 `policy/whitelist.json` 维护（随代码发行，由 `policy.Default` 读取），`-emit-policy-dir` 把它转成 `policy.cbor` 交付给 bundle——`policy.cbor` 是派生件，文档才是唯一定义。文档只写规则（`version`/`hosts`/`rules`/`limits`）；**有效期窗口不在文档里**，由加载方统一盖成"永不过期"（`policy.NoIssueDate`/`policy.NoExpiry`）：日期是策略而不是规则，且 `IssuedAt` 必须是常量，否则每次构建都会挪动 `SNP_APP_HASH`。文档里出现未知字段会被**直接拒绝**，不会静默丢弃——白名单最不能有的失败就是"文件写着一条规则、飞地其实没执行"。改白名单=改这份文档并重新构建。
- **部署时定死、运行期不可改**：TEE 内没有任何修改 Policy 的代码路径，加载发生在进程启动、之后只读。因此不存在轮换接口，也不需要防回滚逻辑。
- 完整性由**证明**背书：TEE 启动时计算这份 Policy 的哈希（`policy.Hash()`），并把它绑进 attestation（仿真落在证据的 `policy_hash` 字段；AWS 上策略文件作为被测 bundle 的一部分被 SNP_APP_HASH 一并测量）。**回执里也带同一个 `policy_hash`**，且验证方一旦 pin 了部署白名单，`attest.Verifier` 会逐条比对回执所载的哈希，不符即拒——这才是"回执证明了飞地按这份白名单运行"。由于策略字节进入了被测 bundle，**换白名单会改变应用测量指纹（`snp-app:<hash>`）**，而不是在运行期静默放宽 TEE 接受的边界。
- **准入**：Provider Agent 上线时，Hub 用同一份 Policy 按 host+path 核对它的上游是否被允许（见第 12 章）；不允许的 Agent 在上线处即被拒，而不是等到作业被 TEE 拒绝。核对的 host 是该 Provider 自己的上游——Hub 启动参数 `-provider-hosts` 有覆盖用覆盖，否则走 Hub 统一 `-host`——因此多 vendor 部署里每个卖家按自家上游独立准入。
- 查询：买家/卖家可先调 Hub 的 `GET /v1/policies`（第 12 章）核对本次部署实际接受的白名单及其哈希，无需直接问 TEE。

### 7.2 Policy 字段

| 键 | 文档键（whitelist.json） | 字段 | 说明 |
|---|---|---|---|
| 1 | `version` | Version | 1 |
| 4 | `hosts` | Hosts | 允许的上游 `host:port` 列表（≤16） |
| 5 | `rules` | Rules | 规则列表（≤64）：`{methods, path, allow_stream, query_keys, allow_any_query}` |
| 7 | `limits` | Limits | `{max_response_bytes, max_body_bytes, allowed_headers}` |
| 8/9 | `issued_at` / `expires_at` | IssuedAt / ExpiresAt | 生效窗口；**不在文档里**，由加载方盖成永不过期 |

> 上表即全部字段。键号是线格式（CBOR）的一部分：空缺的键号一律不再使用，也不会被重新编号。文档键即 `policy/whitelist.json` 的写法，该文件本身就是一份完整示例。

### 7.3 授权判定与拒绝原因

判定顺序（先到先拒）：

| 顺序 | 检查 | 错误 |
|---|---|---|
| 1 | Host 在白名单 | `host is not allowed by policy: "<h>"` |
| 2 | Path 匹配规则（含 `{占位符}`） | `path is not allowed by policy: "<path>"` |
| 3 | Method 在该规则内 | `method is not allowed by policy: "<M> <path>"` |
| 4 | 调用方 Header 在 `AllowedHeaders` | `header is not allowed by policy: "<h>"` |
| 5 | Query 键允许（`QueryKeys` / `AllowAnyQuery`） | `query parameter is not allowed by policy: "<k>"` |
| 6 | 流式是否被允许 | `streaming is not allowed by policy: "<M> <path>"` |
| 7 | 限额：`min(作业, Policy)` | `job exceeds a policy limit: …` |

**上线准入**：Provider Agent 注册时，Hub 用同一份 Policy 按相同顺序预检该部署的全部路由（`Policy.AllowsRoute`），未覆盖即拒绝该 Agent 上线——这样"某上游不允许"在卖家上线处就可见，而不是等到买家请求时被 TEE 拒绝。

凭证由 TEE 从作业携带的信封内解密出 `Secret{Header, Scheme, Token}` 并注入请求（见 7.4）；调用方永远拿不到、也设置不了它——`authorization` 等凭证头在 JobSpec 里出现即被拒（第 3.1 节）。

---

## 7.4 凭证如何到达 TEE（凭证平面与信封）

凭证是**作业携带的**，TEE 不持久化：每个 JobSpec（键 15）带一份 `Envelope`（凭证信封），TEE 在飞地内用私钥解出 `Secret`，注入请求，执行完丢弃。整条链路保证 **Hub 永不接触明文**。

### 7.4.1 `Secret`：凭证的形状

`Secret{Token, Header, Scheme}` 三个字段覆盖所有主流 AI 服务的鉴权形态，Seller 只需填一次：

| 服务 / 形态 | `Header` | `Scheme` | 落网的请求头 |
|---|---|---|---|
| OpenAI 及多数服务 | `authorization` | `Bearer` | `Authorization: Bearer <token>` |
| Anthropic 等 | `x-api-key` | *空* | `x-api-key: <token>` |
| 任意自定义 | 任意头名 | 可选前缀 | `<Header>: <Scheme> <token>`（Scheme 为空则 `Header: token`） |
| 无需鉴权 | *空 Header* | 空 | 什么都不注入（`Token`/`Scheme` 必须也为空，否则非法） |

`Secret` 在每次作业解密后先经 `Validate()`（头名合法性、保留头拒绝、token 无控制字符/首尾空白），不合规即拒、绝不落网。

### 7.4.2 `Envelope`：X25519 混合加密信封

`Envelope{KeyID, Ephemeral, Nonce, Ciphertext}` 是一次性密钥交换的产物（TEE 用 `tee.EncryptCredential` / Agent 用同一函数生成）：

- `KeyID`：收件公钥指纹，TEE 据此拒绝发给旧收件密钥的信封（TEE 重启生成新密钥对，旧信封自然失效，Agent 下次上线自动重封）；
- `Ephemeral` + `Nonce` + `Ciphertext`：一次性 X25519 临时公钥 + AES-GCM 随机 nonce + 密文，密钥由 `ECDH(收件私钥, 临时公钥)` 派生；
- 密文内容是 `{Provider, Secret, IssuedAt}` 的 JSON——**Provider 被绑进密文**，Hub 无法把给 Provider A 的信封改派给 Provider B（TEE 打开后比较声明 Provider 与作业 Provider）。

信封对外有两种形态：控制面上以 **JSON**（`key_id`/`ephemeral`/`nonce`/`ciphertext`，base64）在 Agent 注册时经 Hub 中转；作业面上由 Hub 用 **canonical CBOR** 编码后放进 `JobSpec.Credential`。两条形态编解码都在 `tee`（`EncodeCanonical` / `DecodeEnvelope` / `EncryptCredential`）。

### 7.4.3 凭证生命周期（Agent 上线 → 掉线）

1. **TEE 启动**时生成一对 InboxKey（私钥只在飞地内存，永不落盘；重启即轮换）；
2. **Agent 上线**：拨 Hub 的 AgentGate，先经 Hub 的 `/v1/credential-key` 拉取当前 TEE 公钥，用 `tee.EncryptCredential` 把自己的 `Secret` 密封成 `Envelope`，随注册消息 `AgentRegister` 上报；
3. **Hub** 只把信封（密文）存入自己的**凭证库**（`CredentialStore`，内存或文件），**不在 Hub 内存里出现明文**；
4. **调度时**，Hub 把该 Provider 当前的信封 canonical 编码后放进每次作业的 `JobSpec.Credential`（`execute` 与会话 `/v1/session` 都如此）；
5. **TEE 执行**时用私钥解开信封并注入请求；
6. **Agent 掉线**：Gate 检测到控制流关闭，从凭证库**删除**该 Provider 的信封（撤销注册），之后该 Provider 无凭证可派，作业被 TEE 以 `job carries no credential` 拒绝，而不是用失效/盗用的 token 硬发。

> 安全含义：Hub 全程只见密文信封；即便 Hub 被攻破，它手上也只有打不开的信封。唯一的解密能力在 TEE 私钥，而私钥从不离开飞地内存。一个被攻破的 Hub 能做的极限是"把一个 Provider 的信封随作业转发"，但信封绑定了 Provider 且只对白名单内的 host/path 生效，所以既无法改派、也无法外泄明文。

---

## 8. 验证回执（验签）

```go
import "github.com/tokhive/tee/proof"

err := proof.Verify(signed, proof.VerifyOptions{
    Now:              time.Now(),                 // 验证方时钟；零值用 time.Now()
    AllowedPlatforms: []string{"aws-sev-snp"},    // 只信任这些证明平台；空=不限制
    RequireEvidence:  true,                       // 没有证据取回能力时应置 true，拒绝无内联证据的回执
    MaxAge:           24 * time.Hour,             // 拒绝过老的回执；0=不检查（归档场景）
})
```

`proof.Verify` 检查：结构合法性 →（可选）证据存在 → 平台白名单 → 用回执内嵌的**已证明公钥**验证签名。

> **它不验证证据本身**。把"某个飞地签了"升级为"我信任的飞地签了"，是验证方自己的信任根要做的事：
> - 仿真：`simulated.CheckEvidence(id)` 校验证据格式/非 debug/measurement；`simulated.CheckEvidenceForDeployment(id, policySetHash)` 额外校验部署白名单绑定。
> - 生产（`aws-sev-snp`）：由部署方提供的 RA-TLS 信任根与镜像 measurement 对照（含 `policy_hash` 所对应的部署配置）。
> - 阿里云 / 腾讯云（`alicloud` / `tencent`）：**预留骨架**——验证器已接线但远程证明验证未实现，`Verifier.CheckEvidence` 一律返回 `ErrAttestationNotImplemented`，列入 allowlist 的这两个平台其收据**全部验证失败**（fail-closed），直至证明路径实现后启用。

**最小验证清单**（缺一项都可能被伪造或漏审）：

1. `proof.Verify` 通过；
2. `MatchesStream(chunks)` ——你收到的字节就是回执见证的字节；
3. `JobSpecHash` == 你自己 canonical 编码的 Spec 的哈希（含 body hash）；
4. `ProviderSeq` 连续（第 10.1 节）；
5. 证据链与你信任的 measurement / 部署白名单哈希一致。

---

## 9. 传输行为与重试语义（TEE → AI 服务商）

| 项 | 行为 |
|---|---|
| 协议 | **HTTP/1.1 only**（ALPN 锁 `http/1.1`）；不支持上游 h2 |
| TLS | ≥ 1.2；生产默认用系统信任根（真实服务商证书链） |
| 连接 | **连接驻留**：按 `(Provider, Host)` 池化复用；空闲连接由后台回收器按 `IdleTimeout` 清理 |
| 一次重拨 | 若请求在一条已死的连接上**一个字节都没写出**，TEE 会**重拨一次**重试（没有东西被花掉两次） |
| 半开连接 | 一旦有字节写入后失败，连接**直接丢弃**，绝不以半开状态放回池里复用 |
| 上游非 2xx | **不算错误**：401/429/500 都会照实签回执（带 StatusCode），供计费与争议解决 |
| 截断 | 超过 `min(作业, Policy)` 的响应上限或上游中途断连 → `completion=truncated` |

对调用方的含义：**不要因为收到 401/429 就认为调用失败**——那是被证明过的上游拒绝，回执本身就是证据。

---

## 10. Provider（卖家）视角

### 10.1 你的 token 被怎么用、你能审什么

- **token 如何被平台使用**：你的 token 由供方侧进程（Provider Agent，见 10.3）或一次性工具用 **TEE 收件公钥加密**后随注册上报；Hub 只持有**密文信封**并在每次作业时转发给 TEE，**Hub 本体从不接触你的明文 token**。TEE 在飞地内解密后才把它注入请求（见 7.4）。
- token 只会被注入到 **Policy 白名单内的 host/path/method**（第 7 章）；平台侧无法让 TEE 拿你的 token 去访问白名单外的接口（例如账户、账单类接口）。
- **Agent 掉线立即撤销**：供方 Agent 与控制流断开时，Hub 从凭证库删除该 Provider 的信封，token 停止被使用（见 7.4.3）。
- 每次使用都会产生一张**签名回执**，含：上游状态码、响应字节数、请求字节数、完成状态、时间、Policy 哈希、**单调序号 ProviderSeq**。
- **审计**：回执按 Provider 分目录存储，可用离线验证工具检查签名与序号连续性：

```bash
hub -audit                    # 校验全部 Provider 的回执 + 报告序号缺口
hub -audit -provider openai-sim   # 只看一个 Provider
```

输出示例：`[openai-sim] GAP: N receipts but missing seq [2] (provider was used at least 3 times)`——**序号出现缺口即说明有执行没有交付回执**，这是平台无法抵赖的信号。

### 10.2 定价

- 定价**不在 Policy 里**（Policy 键 12 已作废）。你的报价以**卖家报价表**形式由 Hub 维护（每请求价、每 MB 价、按模型的加价）。
- 结算：回执是你的收入凭证（完成且 2xx 才计费）；平台抽成单独记账，**不改你的卖价**。

### 10.3 Provider Agent（出口代理）

若你希望 TEE 经**你的网络出口**访问 AI 服务商（例如住宅 IP / 固定出口）：

- **Agent 同时承载两件事**：其一是一条反向隧道让 TEE 经你的网络出口访问上游；其二是把你声明的 `token` 用 TEE 收件公钥加密、随注册上报（7.4.3）。所以**你的 token 只写在你自己的 Agent 启动参数里**，平台上只有密文信封。
- Agent 是你机器上的进程，位于 NAT 后**不可被拨入**：它主动拨 Hub 的 AgentGate 并保持反向隧道，断开自动重连。重连按指数退避（起点 1s、封顶 30s，连接成功后重置），且**每次等待都带随机抖动**——因此平台侧（Hub/TEE）重启后，整个机群是错峰回来的，不会同一瞬间一齐冲上来。
- 契约：**多路复用反向隧道**。Agent 主动拨 Hub 的 AgentGate，与 Hub 之间是一条多路复用 WebSocket；Hub 在隧道上为每条流指定一个上游 `host:port`（必须落在 Agent 的 `-targets` allowlist 内），Agent 拨向该 host 并双向复制字节。指派的 host 按 Provider 路由：Hub 的 `-provider-hosts` 有覆盖用覆盖，否则走统一 `-host`——所以你的 `-targets` 必须包含 Hub 会指派给你的那个 host，否则流打不开。Agent **不做应用层代理、不解密**——TEE 与 AI 服务商的 TLS 会话端到端加密封装穿过隧道。
- 安全边界：Agent 永不接触 TLS 密钥，只能看到未参与会话的一段密文；可用 tap 把转发字节落盘自证"只见到密文"。
- **认证形状尽量少配**：Agent 启动时默认按 `authorization` 头 + `Bearer` 前缀上报 token（覆盖 OpenAI 及多数服务）；若你的服务用 `x-api-key` 这类"原样 token 头"，只需传 `-auth-header x-api-key`（`-auth-scheme auto` 会自动改为"无前缀"）。需要完全自定义时再显式写 `-auth-scheme`。
- **可选声明 models 能力**：`-models <逗号分隔的模型 ID>` 声明你的上游能服务哪些模型。Hub 把它当**软能力提示**：调度只把请求派给声明了该模型的 Agent（声明列表里没有该模型的 Agent 被跳过，免得白买上游一次拒绝）；所有在线 Agent 都没声明的模型以"无 Provider 服务该模型"直接拒绝。**注册消息未携带声明（空列表）的 Agent 被 Hub 视为"服务一切"**，调度照常尝试——这只发生在内嵌 provider 包、不配置自动发现的形态；从 CLI 启动时你实际上总会声明或自动发现（见下一条），不会落入该分支。买家的模型目录（`GET /v1/models`，见第 12 节）只列出在线 Agent **声明过**的模型，未声明者不产生目录行。
- **不填 models 时的自动发现**：不带 `-models` 启动时，Agent 从第一个 `-targets` 推断惯例端点 `https://<target>/v1/models`（可用 `-models-url` 显式覆盖），在**拨 Hub 之前**拉取一次，按 OpenAI `/v1/models` 惯例解析（`{"object":"list","data":[{"id":…}]}`，或退化为逐行模型 ID 的纯文本）。**拉取失败或列表为空 = 致命配置错误**：Agent 报错并拒绝上线，绝不会静默地以"服务一切"注册——提示信息会同时说明"没填 models"与"URL 拉取失败"两件事。上游为自签/仿真 TLS 时用 `-ca <PEM 文件>` 注入发现请求的信任根。
- 启动参数要点：`-hub <AgentGate URL>`、`-key <共享密钥>`、`-provider <标识>`、`-token <你的 access token>`、`-targets <允许的 host:port>`、`-auth-header <鉴权头，默认 authorization>`、`-auth-scheme <auto|Bearer|其它|空>`、`-price <微单位/请求，0 表示接受平台默认>`、`-models <模型 ID 逗号列表，留空则自动发现>`、`-models-url <显式发现 URL，覆盖惯例端点>`、`-ca <发现用 CA PEM，仿真自签上游需要>`、`-tap <落盘路径>`。

---

## 11. 接入清单（上线前逐项打勾）

- [ ] 用**确定性 CBOR**（整数键、键排序、最短长度、无不定长）编码；Go 方直接用 `tee` 的 `EncodeCanonical`
- [ ] JobID 每次随机 16 字节；Nonce 8–64 字节；ExpiresAt 设置为"现在 + 很短的窗口"
- [ ] BodyHash = `sha256("TokenHive.RequestBody.v1" ‖ body)`，且发送体与之一致
- [ ] 不设置任何 TEE 独占头（`authorization`/`host`/`content-length`/…）
- [ ] SSE 读取严格按分帧规则（保留前导空格、不 trim 尾部、空 chunk 计数）
- [ ] 区分 `receipt` 帧与 `error` 帧；无回执 = 不可结算（拒绝类错误不消耗 ProviderSeq，见 4.2 末注）
- [ ] 验签 + `MatchesStream` + `JobSpecHash` 自算比对
- [ ] 记录每个 Provider 的 `ProviderSeq` 并检查缺口
- [ ] 生产环境：Hub↔TEE 启用 mTLS（部署层），并校验 attestation 的 measurement 与部署白名单哈希
- [ ] 明确：回执**不含模型信息**；若需模型级对账，在 Hub 侧留痕

---

## 12. 相关但不属于 TEE 的接口

**Hub 用户面 API**（终端用户用 OpenAI SDK 直接调）：`POST /v1/chat/completions`、`POST /v1/messages`（Anthropic 格式）、`POST /v1/responses`（OpenAI Responses 格式）。要点：

- Hub 是**字节中继**，不改写上游帧：`/v1/chat/completions` 追加 `data: [DONE]` 终止标记；`/v1/messages` 以 `message_stop` 结束、`/v1/responses` 以 `response.completed` 结束，**不追加 `[DONE]`**。
- 长会话：Hub 另有用户面 WebSocket 端点 **`GET /v1/session`**（模型取自首帧 JSON，子协议原样协商；用户关闭时 Hub 会向上游发 close 并在宽限期内保留收据）。它与 TEE 侧同路径端点（第 5 章）**不是同一个**——前者面向终端用户，后者是 Hub↔TEE 内部面。Hub 连 TEE 时仍用 `/v1/session`，而 TEE 连上游的路径默认是 `/v1/realtime`，可用 `-session-upstream-path` 配置。接入方务必确认打的是哪个面。
- 请求体中的 `model` 字段决定走哪个 Provider（最低价优先）；身份为 `X-TokenHive-Key` 头（v1 占位，非最终鉴权方案）。
- **模型目录**：`GET /v1/models` 列出当前**在线** Agent 声明的全部模型及其最低在线价（即调度器此刻会实际派发的价格），响应为 `{"models":[{"model","provider","price_micros"}, …]}`。可选 `?q=<子串>` 做大小写不敏感过滤：精确 ID（`?q=claude-sim-haiku`）与片段（`?q=deepseek` 命中 `deepseek-pro` 与 `deepseek-flash`）都可搜。目录完全由 Hub 内存中的在线供应算出，**不触发任何对 Agent 或上游的探测**；未配 Agent 门的 Hub 返回空目录。
- **策略白名单**：`GET /v1/policies` 输出 Hub 侧加载的**部署白名单**（与被测 bundle 携带的策略文件同源），买家/卖家可在发起调用前核对 TEE 允许访问的源头 AI 服务商范围，无需去问 TEE。全部署只有一份，因此响应也只描述这一份：`{"policy_hash":"<hex>","policy":{"hosts":[…],"rules":[…],"max_response_bytes":…,"max_body_bytes":…,"allowed_headers":[…],"issued_at":…,"expires_at":…}}`——没有 `provider` 维度可查，因为不存在按 Provider 划分的白名单。当 Hub 启动时因策略文件缺失未能装入白名单，会在 `unavailable` 字段置 `true` 表示（此时记日志，但不影响其余接口）。它与 `/v1/models` 同属"部署配置的只读视图"模式。
- 调度失败（无 Provider / 配额）在首字节写出前返回 JSON 错误（404/429/502），而非 SSE 错误帧。

---

## 13. 限制与常量速查

| 项 | 值 |
|---|---|
| 支持方法 | GET / POST / PUT / PATCH / DELETE（**无 HEAD**） |
| JobID | 16 字节 |
| BodyHash | 32 字节 |
| Nonce | 8–64 字节 |
| Host 长度 | ≤ 253 |
| Path 长度 | ≤ 2048（绝对路径，无 `.` / `..`） |
| Query 长度 | ≤ 4096（不含 `?`） |
| Headers | ≤ 32 项 |
| Provider 名 | `[a-z0-9_-]`，≤ 64 |
| 请求体上限 | 50 MiB（`Policy.Limits.MaxBodyBytes`，按发往上游的字节算，压缩过的按压缩后算） |
| 整个 CBOR 请求上限 | 52 MiB（`tee.MaxExecuteBody`） |
| 读取请求的时限 | 45 秒 |
| 在途请求体总预算 | 默认 1024 MiB（`TEE_REQUEST_MEMORY_MIB`，最小 116），其中 64 MiB 只留给 1 MiB 以内的请求 |
| 调用方不读响应的时限 | 2 分钟（单次写出，不限制响应总时长） |
| 响应上限 | `min(作业 MaxResponseBytes, Policy 限额)`，Policy 限额 32 MiB |
| 会话空闲超时 | 5 分钟 |
| 会话首帧读超时 | 30 秒 |
| 上游协议 | HTTP/1.1（ALPN 锁定），TLS ≥ 1.2 |
| 证明平台 | `simulated`（仿真）/ `aws-sev-snp`（生产） |
| 回执签名 | ECDSA P-256 SHA-256 ASN.1，域 `TokenHive.ExecutionReceipt.v1` |

## 14. 错误文本速查

**通道说明**：下表各行分属不同通道——前三行在 SSE 开始前以非 200 状态和纯文本返回（见 4.1 第 1 步）；两个会话专有行经 WebSocket **Text 控制消息** `{"error": ...}` 返回（见本表后注）；末行"传输/上游失败"实际**签发回执**而非错误帧；其余各行是 `/v1/execute` 的 SSE `event: error` 帧 data（HTTP 200 下）。拒绝类错误一律**不签发回执、不消耗 ProviderSeq**；唯一例外是执行中内部故障（如 `sign receipt: ...`，SSE error 帧但序号已消耗），见 4.2 末注。

| 文本（前缀） | 含义 | 是否消耗 ProviderSeq |
|---|---|---|
| `request body too large` | 整个 CBOR 请求超过 52 MiB（**HTTP 413**，非 SSE） | 否 |
| `tee is holding as many request bytes as it may; …` | 在途请求体的内存预算不足（**HTTP 503** + `X-TokenHive-Busy: 1`，非 SSE），可稍后重试同一作业 | 否 |
| `decode request: …` | 请求体不是 canonical CBOR（**HTTP 400**，非 SSE） | 否 |
| `unsupported job spec version: …` | Version ≠ 1 | 否 |
| `invalid job ID / nonce / body hash / expiry / limit` | 结构校验失败 | 否 |
| `job spec has expired: …` | 超过 ExpiresAt | 否 |
| `request body does not match the hash committed in the job spec` | 请求体与 BodyHash 不符 | 否 |
| `host / path / method / header / query … not allowed by policy` | 白名单拒绝 | 否 |
| `streaming is not allowed by policy` | 该规则不允许流式 | 否 |
| `job exceeds a policy limit: …` | 作业 MaxResponseBytes 超过 Policy 限额 | 否 |
| `request body exceeds the policy limit: …` | 请求体超过 Policy 的 MaxBodyBytes（在 Policy 授权之后检查） | 否 |
| `job carries no credential: provider: "…"` | 作业未携带凭证信封（该 Provider 无在线的 Agent / 未注册） | 否 |
| `credential envelope is bound to provider "…", not "…"` | 信封密文里绑定的 Provider 与作业不一致（改派被拒） | 否 |
| `envelope was not encrypted for this inbox key` / `envelope failed to decrypt …` | 信封密钥 ID 或解密失败（发给旧收件密钥 / 被篡改） | 否 |
| `invalid credential secret: …` | 解出的 `Secret` 形状非法（头名/保留头/token 控制字符等） | 否 |
| `submitter rejected: …` | 部署方启用了 `SubmitterVerifier` 并拒绝该提交方 | 否 |
| 会话专有：`streaming session must carry an empty body: got N bytes` | 会话作业带了非空 body | 否 |
| 会话专有：`streaming session must carry an empty body: Spec.Session is false` | 会话端点收到未置 `Session` 的 Spec | 否 |
| 传输/上游失败（连接、TLS、上游异常） | 一旦进入执行（序号已分配）即签发回执而非 error 帧：无字节产出 → `failed`；中途断流 → `truncated`。回执之前另有 `failure` 帧说明原因（见 4.2(b)） | 是（已消耗，但以回执记账） |

会话首帧解析失败时，TEE 以 Text 控制消息返回，例如 `{"error":"first frame must be binary"}`、`{"error":"decode session request: …"}`；30 秒内未收到首帧则以策略违规关闭连接。

---

*改动协议字段（尤其 CBOR 键号）前请先与 TokenHive 团队确认——键号一旦发布即不复用。*
