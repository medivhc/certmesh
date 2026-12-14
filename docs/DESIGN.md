# certmesh 设计文档（W-01）

> 状态：设计评审稿 · 2026-12-13
> 范围：私有 CA 层次、设备/服务证书 profile、Nexus NodeId 身份映射与注册协议、mTLS 信任与吊销、SQLite/文件存储 schema、Go 接口草案、三平台（linux/amd64、windows/amd64、android/arm64）测试与 CI 矩阵、certwarden 联动边界。
> 验收：本文覆盖 issue #1 的全部交付项，可直接作为 W-02 骨架与 W-10…W-15 实现的依据；所有裁决都给出理由与被否决方案。

---

## 0. 摘要与结论

certmesh 是 **certwarden 之上的内部身份层**，不是第二套公网证书系统：

- `mesh-ca`（Linux 单二进制）持有 **在线中间 CA**，按设备/服务主体签发**短寿命**证书，维护吊销状态并发布 CRL/OCSP；**根 CA 私钥离线**，只用于签中间证书与信任包清单。
- `mesh-agent`（linux/windows/android 单二进制）在设备本地生成私钥（**私钥不出设备**），以 Nexus NodeId 为设备主体走“**请求 → 管理员批准 → 签发**”的两段式注册；之后按 2/3 生命周期自动轮换。
- `meshnet`（Go 库）给业务服务提供 `ServerTLS` / `ClientTLS` / `PeerFromContext`，在标准库 TLS 之上补上 **吊销检查 + NodeId/SAN 授权**，因为 Go 的 `crypto/tls` 默认不检查吊销。
- 与 Nexus 的关系：**NodeId 是唯一设备主体**；复用 Nexus 的 `node-<base32>` 编码与 Ed25519 身份语义，但 certmesh 的证书由私有 CA 签发，解决 Nexus 现网“自签证书只能表达 NodeId、无法集中吊销/授权”的缺口。
- 与 certwarden 的关系：公网 ACME 证书仍归 certwarden；certmesh **只读导出内部证书清单**（`mesh.inventory.v1`）给 certwarden 看板，不共享数据库、不互相 import 内部包。

### 0.1 交付项对照

| issue #1 要求 | 本文位置 | 状态 |
|---|---|---|
| 模块划分 | §3、§10 | ✅ |
| Go 接口草案 | §10（含可直接落地的类型/接口） | ✅ |
| 关键算法/协议裁决 | §2、§4（含选型对比与被否决方案） | ✅ |
| SQLite/存储 schema | §5（完整 DDL + 文件布局 + 不变式） | ✅ |
| 测试策略 | §11（单元/集成/负向/跨平台） | ✅ |
| 三平台 CI 矩阵（windows/amd64 + android/arm64） | §11.5（可复制的 workflow） | ✅ |
| 复核总览 D1–D3 | §0.2（D3 在总览中缺失，本文补裁） | ✅ |
| 可作为骨架依据 | §12 工作包拆分到 W-02/W-10…W-15 | ✅ |

### 0.2 决策复核结论（总览 D1–D3）

> 事实核对：`docs/coordinator/00-overview.md` 只列了 **D1、D2**，没有 D3。issue 要求“复核 D1–D3”，因此本文把“D3 缺失”本身作为评审发现，并补裁 D3。

| 决策 | 复核结论 | 关键理由 |
|---|---|---|
| **D1** 根私钥离线保管（HSM 思路，文件加密起步） | **确认，细化落地方式** | 根私钥只在离线签名机出现；用 Argon2id 派生密钥 + AES-256-GCM 加密；服务器只持有中间 CA 私钥（同样加密）。`crypto.Signer` 抽象预留 PKCS#11/HSM，v1 不实现。根密钥**永不**进入 `mesh-ca` 进程。 |
| **D2** 与 Nexus vault 集成存私钥 | **修正：v1 不能依赖，改为“加密文件 + SecretStore 接口”** | 截至核对，Nexus “Cloud Vault” 是**离线信箱（roadmap）**：对端离线时把补丁放对象存储隐藏目录，对端上线拉取；它不是 KMS/密钥库，也没有读回私钥的运行时 API。把 CA 私钥托付给它既不可用也不安全。v1 用主密钥加密落盘 + 离线备份；等 Nexus 提供真正的 KV/KMS 再实现 `NexusVaultStore`，接口先留好。 |
| **D3**（总览缺失） | **补裁：单一设备主体原则** | 设备主体 = Nexus NodeId，证书只是“该主体当前签名密钥”的绑定；不引入第二套 device ID、不用 IP/主机名做主体。NodeId 与签名密钥**解耦**（`nexus node rotate-key` 后 NodeId 不变，见 `nexus-core/src/identity.rs`、`nexus-network/src/keystore.rs` 注释），因此证书主体绑定 NodeId，密钥轮换通过重签证书表达，设备身份不漂移。 |

### 0.3 本文新增裁决（D4–D12）

| 编号 | 决策 |
|---|---|
| D4 | **自研薄 CA**（`crypto/x509` + `golang.org/x/crypto/ocsp`），不引入 step-ca/cfssl/Vault；理由见 §4.1。 |
| D5 | 根 CA **ECDSA P-384**（10 年）；中间 CA **ECDSA P-384**（3 年）；叶子证书默认 **Ed25519**，另设 `service-ecdsa-p256` 兼容 profile；mTLS 最低 **TLS 1.3**。 |
| D6 | 设备证书默认 **72h**，服务证书 **168h**，管理员证书 **12h**；续期在 **2/3 生命周期**触发并加 ±10% 抖动；过期后 **7 天宽限续期**，超出必须重新注册。 |
| D7 | 吊销以 **CRL 为主（10 分钟发布、30 分钟 nextUpdate）**，**简化 OCSP 为辅**；因为 Go TLS 不查吊销，检查逻辑放在 `meshnet`，默认 `crl` + 软失败窗口，关键服务可配 `strict` 硬失败。 |
| D8 | 注册采用 **两段式请求/批准**：一次性 join token 只授予“发起请求”的权利，**不证明设备身份**；管理员批准时才把 CSR 公钥与 NodeId 绑定。默认 `auto_approve=false`，无头机群可显式开启“token 绑定公钥指纹”的自动批准。 |
| D9 | 设备/服务私钥 **本地生成、永不托管、永不上传**；CA 只接收 CSR。管理员证书私钥也在管理员机器生成。 |
| D10 | 存储用 **SQLite（modernc.org/sqlite，纯 Go、免 cgo）+ 文件系统**；WAL、单写者、嵌入式迁移；证书/CRL/信任包文件先落盘再写库。 |
| D11 | 控制面 **REST/JSON over mTLS**（注册除外），管理面额外支持 **Unix socket（0600）**；不用 gRPC，减少依赖与跨平台复杂度。 |
| D12 | Go 基线 **go 1.25.0 + toolchain go1.25.5**（与 certwarden 一致），`CGO_ENABLED=0`；agent 端**不引入 SQLite**，状态用文件，保证 android/windows 可交叉编译。 |

---

## 1. 背景、目标与边界

### 1.1 定位

certwarden 解决“公网域名证书的签发/续期/分发”；Nexus 解决“设备身份（NodeId）与覆盖网连通”。两者之间缺一层：

1. Nexus 的传输证书是**每设备自签**的 Ed25519 证书，SAN 里放 NodeId（`crates/nexus-network/src/tls.rs`）。它能证明“对端持有某 NodeId 的私钥”，但**没有统一 CA、没有角色授权、没有集中吊销、没有到期治理**。
2. certwarden 的证书是**公网域名**证书，主体是域名，不是设备/服务身份，且依赖 ACME 公网可达。

certmesh 填补的正是这层：**私有 CA 签发的内部身份证书 + 面向服务的 mTLS 校验 + 与 NodeId 的强绑定**。公网证书继续由 certwarden 管，二者只在“统一视图”层面汇合。

### 1.2 目标

1. **私有 CA 可用**：离线根 + 在线中间；一条命令完成初始化、签发、吊销、CRL/OCSP 发布。
2. **身份可绑定**：每张设备证书都能追溯到一个 Nexus NodeId；绑定关系可审计、可撤销、不因密钥轮换而丢失。
3. **短寿命 + 自动轮换**：设备证书 72h，服务证书 7d；断网可续命到宽限期；轮换不中断在跑的服务。
4. **mTLS 开箱即用**：业务服务 5 行代码接入；对端身份（NodeId/角色/服务名）可直接从 `context` 取；吊销默认生效。
5. **吊销闭环**：撤销后 ≤10 分钟通过 CRL 传播；OCSP 提供单证书实时查询；撤销动作幂等、可审计。
6. **跨平台**：agent 在 linux/windows/android(Termux) 行为一致；无 cgo；不需要 root（Android 不写系统信任库）。
7. **可运营**：结构化日志、Prometheus 指标、`meshctl` 管理 CLI、`doctor` 自检；备份/恢复有文档和演练脚本。
8. **可联动**：向 certwarden 看板导出内部证书清单，形成“公网 + 内部”统一视图（只读、单向）。

### 1.3 非目标（v1 明确不做）

- 不做公网 ACME、DNS-01、HTTP-01；公网证书仍归 certwarden。
- 不做通用 PKI 托管平台（多租户、多组织、证书模板市场）。
- 不做 HSM/PKCS#11 的完整实现（只留 `crypto.Signer` 适配位与接口文档）。
- 不做证书透明日志（CT）、OCSP stapling 管理、CRL delta。
- 不做 Nexus 覆盖网的替代或修改；不要求 Nexus 改协议。
- 不做设备私钥托管/恢复（丢失私钥 = 重新注册）。
- 不做 Windows 证书存储（`certstore`）自动安装；只写 PEM 文件，安装由使用方决定。
- 不做 Android 系统级 CA 安装（需要用户手动/企业 MDM，v1 只提供 PEM bundle 与 App 内信任）。

### 1.4 约束与假设

- **NodeId 事实**（已核对 Nexus 源码）：
  - 规范形式 `node-<base32>`，base32 无填充、小写，32 字节；也接受 64 位 hex 输入（`nexus-core/src/identity.rs`）。
  - `nexus node id --json` 输出 `{"node_id": "...", "public_key_hex": "..."}`（`nexus-cli/src/main.rs`）。
  - `nexus node rotate-key` 轮换签名种子但**保留 NodeId**（`nexus-network/src/keystore.rs`）；因此 **NodeId ≠ 当前公钥**，不能把“base32(pubkey) 等于 NodeId”当永久不变式。
  - 当前 Nexus **没有**“用节点身份私钥签名任意挑战”的 IPC/CLI（已检索 `IpcRequest`，无 sign/attest 类请求）。这直接决定 D8 的两段式注册。
- `nexusd` 与 `mesh-agent` 可能同机也可能不同机；同机时可读 `identity.json`（0600），但 v1 不把“读 Nexus 私钥”作为默认路径。
- 设备可能位于 NAT 后，只能出站；`mesh-ca` 需要被设备通过 Nexus 覆盖网域名或内网地址访问。
- 时间同步是硬前提：CA 与设备都要有 NTP；允许 ±5 分钟时钟偏差；证书 `NotBefore` 回拨 5 分钟以容忍设备慢钟。
- 生产 mTLS 必须 TLS 1.3；TLS 1.2 仅为 `service-ecdsa-p256` 兼容 profile 保留（Ed25519 在 TLS 1.2 不受支持）。
- 根签名机可以完全离线；中间 CA 私钥只存在于 `mesh-ca` 主机，加密落盘。

### 1.5 术语

| 术语 | 含义 |
|---|---|
| NodeId | Nexus 设备主体标识，`node-<base32>`；稳定、可跨密钥轮换 |
| 设备证书 | 绑定 NodeId + 设备当前公钥的叶子证书，默认 Ed25519、72h |
| 服务证书 | 绑定服务名（DNS SAN）的叶子证书，供 listener 使用 |
| 管理员证书 | 仅 clientAuth、短寿命、带 `admin` 角色的运维证书 |
| join token | 一次性注册令牌，只允许“发起注册请求”，不代表身份 |
| enroll request | 待批准的注册请求（NodeId + CSR + 角色） |
| trust bundle | 根 + 中间 + 元数据 + 根签名清单，供离线校验与分发 |
| CRL | 证书吊销列表，由中间 CA 签发，单调递增编号 |
| 宽限期 | 证书过期后仍允许用旧证书续期的窗口（默认 7 天） |
| meshnet | 业务服务使用的 mTLS 库（TLS 工厂 + 对端身份 + 吊销检查） |

---

## 2. 信任模型与身份

### 2.1 CA 层次

```text
Root CA（离线，ECDSA P-384，10y，路径长度 1）
  └── Mesh Intermediate CA（在线 mesh-ca，ECDSA P-384，3y，pathlen 0）
        ├── Device Cert（Ed25519，72h，clientAuth+serverAuth）
        ├── Service Cert（Ed25519 / ECDSA P-256，168h，serverAuth+clientAuth）
        ├── Admin Cert（Ed25519，12h，clientAuth）
        └── OCSP Responder Cert（ECDSA P-256，90d，id-kp-OCSPSigning，由中间 CA 签）
```

规则：

1. **根只签中间证书和 trust bundle 清单**，不签叶子；根私钥不出离线机。
2. 中间 CA 是唯一在线签发者；`mesh-ca` 不持有根私钥（配置层面拒绝启动）。
3. OCSP responder 使用**委派证书**（`id-kp-OCSPSigning`），不直接用中间 CA 私钥签响应；responder 私钥可与中间 CA 同机加密存放，但用途隔离。
4. 中间 CA 到期前 90 天告警，轮换流程：离线签新中间 → 新旧中间并行进 trust bundle → 新叶子只用新中间 → 旧中间到期后移出。
5. 所有证书带 `SKI`/`AKI`；CRL 带 `AKI` 与单调 `CRL Number`。
6. 禁止跨 CA 交叉签名（避免信任图复杂化）；不同环境（prod/staging）用不同根。

### 2.2 证书 profile

| 字段 | `device` | `service` / `service-ecdsa-p256` | `admin` |
|---|---|---|---|
| 公钥算法 | Ed25519 | Ed25519 / ECDSA P-256 | Ed25519 |
| 有效期 | 72h | 168h | 12h |
| 续期触发 | 48h（2/3） | 112h（2/3） | 8h |
| EKU | clientAuth + serverAuth | serverAuth + clientAuth | clientAuth |
| KeyUsage | digitalSignature | digitalSignature | digitalSignature |
| CN | `node-<base32>` | 服务名（如 `api.mesh.internal`） | `admin:<name>` |
| DNS SAN | NodeId + 可选主机名 | 服务名 + 别名 | 无 |
| URI SAN | `spiffe://<td>/device/<node-id>` | `spiffe://<td>/service/<name>` + `.../device/<node-id>` | `spiffe://<td>/role/admin` + `.../device/<node-id>` |
| 角色 URI SAN | `spiffe://<td>/role/<role>`（≤8 个） | 同左 | 固定 `admin` |
| CRL DP | `http://<ca-host>/v1/crl/<issuer-id>.crl` | 同左 | 同左 |
| AIA OCSP | `http://<ca-host>/v1/ocsp` | 同左 | 同左 |
| 可否续期 | 是（含宽限期） | 是 | 否（过期重签） |

补充：

- `<td>` 为可配置 trust domain，默认 `mesh.internal`。我们**复用 SPIFFE ID 的字符串格式**，但不实现 SPIFFE Workload API，不声称 SPIFFE 合规；这只是稳定的 URI SAN 命名空间。
- 角色放在 **URI SAN** 而不是自定义扩展：标准解析器可直接读、无需维护私有 OID；角色由 CA 根据批准结果写入，设备不能自报。
- 设备证书同时带 `serverAuth`，允许设备上的本地服务用同一张证书做 listener；是否允许由 `meshnet` 策略决定。
- `service` 证书的 CN 与主 DNS SAN 取自已批准的 `service_name`（注册请求字段），CA 必须校验它是合法 DNS 名且属于允许的命名空间（默认 `*.mesh.internal`），不能让请求方任意指定公网域名。
- `admin` 证书不带 `serverAuth`，避免被误用为服务端；仍绑定到管理员的 NodeId 设备记录（`device_id` 非空），保证可追溯。
- 叶子证书**不带** `basicConstraints CA=true`；中间 CA 带 `pathlen:0`。
- 序列号：128-bit `crypto/rand`，最高位清零（RFC 5280 正整数），并保证库内唯一（唯一索引兜底）。

### 2.3 NodeId 与证书的映射：方案对比与裁决

| 方案 | 做法 | 优点 | 缺点 | 结论 |
|---|---|---|---|---|
| A. NodeId 直接当公钥 | 由 `base32(pubkey)` 反推公钥，证书公钥必须等于 Nexus 身份公钥 | 绑定最强，无需额外登记 | rotate-key 后 NodeId 与公钥解耦，方案失效；agent 需读 Nexus 私钥，扩大攻击面 | ❌ 否决 |
| B. 证书只放 NodeId，不校验公钥来源 | CSR 任意公钥 + NodeId 字符串 | 简单 | 任何人可拿公开 NodeId 冒名注册 | ❌ 否决 |
| C. 两段式批准 + 管理员核对 | join token 发起请求；管理员在 Nexus 节点清单中核对 NodeId，再批准 CSR 公钥 | 当前 Nexus 能力下可落地；token 泄露不足以冒名；有审计 | 首次注册需人工（可对无头机群开自动批准策略） | ✅ **采用（D8）** |
| D. Nexus 私钥签名挑战（PoP） | agent 用 Nexus 签名密钥签 nonce+CSR hash | 全自动、密码学强绑定 | Nexus 当前无签名 IPC；需改 Nexus 或读私钥 | ⏳ 预留 `Attestor` 接口，等 Nexus 支持后升级 |

补充规则：

1. 证书的 CN 与 DNS SAN **必须**包含规范 NodeId；服务端在签发时强制校验，而不只是信任 agent 自报。
2. 注册请求记录 `leaf_pubkey_hex`；批准时把 NodeId、公钥、角色、profile 一起固定。**同一 NodeId 换公钥（重装/rotate）必须重新批准**，防止 token 复用。
3. NodeId 解析同时接受 `node-<base32>` 与 64 位 hex，但**存储与展示统一为规范小写形式**。
4. 如果未来 Nexus 提供签名能力，`identity.Attestor` 增加 `Prove(ctx, nodeID, challenge)`，注册从“人工批准”降级为“PoP + 策略”；协议字段已预留 `proof`。

### 2.4 注册协议（两段式）

```text
设备                                      mesh-ca                         管理员
 │ 1. mesh-agent 生成 Ed25519 密钥对（本地）
 │ 2. 读取 nexus node id --json → NodeId + pubkey
 │ 3. POST /v1/enroll/requests  (join token, NodeId, CSR, roles)
 │ ───────────────────────────────────────────▶ 记录 pending（token 单次消费）
 │ ◀────────────── 202 {request_id, status:pending}
 │                                                              4. meshctl enroll list
 │                                                              5. 核对 Nexus node list 的 NodeId
 │                                                              6. meshctl enroll approve <id>
 │                                              ── 校验 CSR/NodeId/角色 ──▶ 签发
 │ 7. GET /v1/enroll/requests/<id>（带 request secret）
 │ ◀────────────── 200 {cert_pem, chain_pem, trust_bundle}
 │ 8. 原子落盘，启动续期循环
```

安全要点：

- **join token**：32 字节随机、只存 SHA-256；默认单次、15 分钟过期；可绑定 `node_id` 与 `leaf_pubkey_hex`（自动批准模式必须绑定公钥）。
- **request secret**：创建请求时返回一次性 secret（只存哈希），设备凭它轮询结果；防止别人按 request_id 拿走证书。
- **批准**：默认必须管理员；`auto_approve` 仅在 `token.bound_pubkey_hex == CSR 公钥` 且 `token.bound_node_id == 请求 NodeId` 时生效，并写审计。
- **拒绝/过期**：pending 请求 24h 过期；被拒后可重新发起，但同一 NodeId 的 pending 唯一（防刷）。
- **限流**：按 IP + NodeId 双维度；注册端点默认 10 req/min/IP，失败计数进审计。
- **不可重放**：请求不可修改；批准后 CSR 哈希不一致直接拒绝。

### 2.5 mTLS 校验策略

`meshnet` 的校验顺序（客户端与服务端一致）：

1. TLS 1.3 握手；`MinVersion=TLS1.3`（兼容 profile 例外）。
2. `x509.Verify`：链到 trust bundle 中的根/中间；校验 EKU、KeyUsage、有效期（含 5 分钟回拨）。
3. **NodeId 一致性**：证书 CN 或 DNS SAN 中的 NodeId 必须唯一且格式合法；设备证书必须含 URI SAN `.../device/<node-id>`，两者一致。
4. **角色提取**：从 URI SAN 提取 `role/*`、`service/*`、`device/*`；去重、限量（≤16 个 URI）。
5. **吊销检查**：按策略 `none|crl|ocsp|either`；默认 `crl`，soft-fail 仅当 CRL `thisUpdate` 在 2×nextUpdate 窗口内；`strict` 模式下任何取不到/过期都拒绝。
6. **授权**：调用方传入 `Policy`（允许的角色/NodeId/服务名），不匹配返回 403 语义的握手失败。
7. **会话**：mTLS listener 默认关闭 TLS 会话票据，避免旧客户端身份被恢复；确需开启时轮换 `SessionTicketKey` 并把票据寿命压到 ≤1h。

服务端策略示例（YAML）：

```yaml
policies:
  - name: api-from-agent-runtime
    listen: api.mesh.internal
    allow:
      roles: ["agent-runtime"]
      nodes: []                 # 空 = 不限
    revocation: crl
    strict: true
  - name: admin-api
    listen: admin.mesh.internal
    allow:
      roles: ["admin"]
    revocation: ocsp
    strict: true
```

### 2.6 轮换与吊销

**轮换（正常路径）**

- agent 在 2/3 生命周期发起 `POST /v1/renew`（mTLS，携带当前证书）。
- 服务端校验：证书链有效、NodeId 匹配、设备 `active`、未吊销；签发同 profile、同角色的新证书；旧证书置为 `superseded`（`replaced_by` 指向新证书），**在自然过期前仍然可以完成 TLS 握手**（`meshnet` 只看证书有效期与 CRL，不看 DB 状态），从而支持平滑重叠。
- 设备先写新证书文件，再原子切换 `current` 指针，最后通知使用方 reload；旧文件保留一个周期以便回滚。
- 续期请求与签发结果幂等：`Idempotency-Key`（agent 生成）在 24h 内重复请求返回同一张证书。

**宽限期**

- 证书过期 ≤7 天：`/v1/renew` 用 `RequireAnyClientCert` + 手动校验（接受过期），仅允许续期，不允许其他 API。
- 超过宽限期：只能重新走注册（join token + 批准）；旧设备记录保留，便于审计。

**吊销（异常路径）**

| 触发 | 动作 |
|---|---|
| 设备丢失/被盗 | `meshctl cert revoke --node-id ... --reason keyCompromise`；设备状态置 `revoked`，后续注册需管理员解封 |
| 私钥疑似泄露 | 吊销当前证书 + 该 NodeId 的所有 active 证书；强制重新注册 |
| 服务下线 | 吊销服务证书，保留记录 |
| 中间 CA 轮换 | 旧中间到期自然失效；紧急情况吊销旧中间并发布新 trust bundle |
| 根泄露 | 灾难流程：新根重建、全网重注册（文档化演练，不在 v1 自动化） |

吊销语义：

- 吊销**不可逆**；重复吊销同一 serial 幂等（保留首次时间/原因）。
- 吊销后立即触发 CRL 重建（不等 10 分钟周期），并递增 CRL Number。
- CRL 条目保留到证书自然过期 + 7 天，之后可裁剪；`crl_publications` 历史保留最近 100 版。
- OCSP 查询已吊销 serial 返回 `revoked`（含 revocationTime/reason）；未知 serial 返回 `unknown`；格式错误返回 `malformedRequest`。

### 2.7 与 Nexus 传输身份的兼容与边界

- Nexus 传输证书的约定：**Ed25519 自签、DNS SAN = `node-<base32>`、CN 同名**。certmesh 的 `device` profile 刻意保持同样的 SAN/CN/算法，使同一身份语义在两处一致。
- **但 certmesh 不能假设 Nexus 会直接加载外部证书**：当前 Nexus 的 `identity.json` 只存 seed 与 node_id，传输层自行生成自签证书。v1 不修改 Nexus，也不把 certmesh 证书写进 Nexus 的 keystore。
- 因此 v1 的落地方式是**并行身份**：Nexus 覆盖网继续用自签证书保证连通；业务 mTLS（agent-runtime、api 等）用 certmesh 证书。两者共享 NodeId，但信任路径不同。
- W-13 提供“衔接示例”：如果 Nexus 后续支持外部证书配置，`meshnet` 的证书可直接复用；如果继续自签，则在应用层做 NodeId 白名单（Nexus 已有能力）+ certmesh mTLS 双层。
- 明确**不做**：把 certmesh 根加入 Nexus 的信任链、要求 Nexus 校验 CRL、在覆盖网内做证书透明。

---

## 3. 总体架构

### 3.1 进程与部署拓扑

```text
                    ┌────────────────────────────┐
                    │  离线签名机（air-gapped）   │
                    │  meshctl ca init-root      │
                    │  meshctl ca sign-intermediate
                    └─────────────┬──────────────┘
                                  │ 中间证书（公开）+ 加密根密钥备份
                                  ▼
┌──────────────────────────────────────────────────────────────┐
│ mesh-ca（Linux，systemd）                                     │
│  - 中间 CA 私钥（AES-256-GCM 加密）                           │
│  - SQLite（证书/设备/吊销/审计）                              │
│  - REST API（注册/续期/CRL/OCSP/清单）                        │
│  - Unix socket 管理面（本机 meshctl）                         │
│  - Prometheus /metrics, /healthz, /readyz                     │
└───────┬───────────────────────────────┬──────────────────────┘
        │ mTLS（覆盖网或内网）           │ 只读清单发布（文件/HTTP）
        ▼                               ▼
┌───────────────────────┐      ┌────────────────────────┐
│ 设备 mesh-agent       │      │ certwarden 看板         │
│  - 本地密钥/证书       │      │ 公网证书 + 内部证书清单  │
│  - 注册/续期/状态      │      └────────────────────────┘
└───────┬───────────────┘
        │ 提供 PEM 路径 / meshnet
        ▼
┌───────────────────────┐
│ 业务服务（agent-runtime/api/...）│
│ meshnet.ServerTLS/ClientTLS     │
└───────────────────────┘
```

部署单元：

| 组件 | 平台 | 交付物 | 依赖 |
|---|---|---|---|
| `mesh-ca` | linux/amd64（主）、linux/arm64 | 单二进制 + systemd unit | 无 cgo、无外部 DB |
| `meshctl` | linux/windows/android | 单二进制（可与 agent 同包） | 仅本地文件/socket |
| `mesh-agent` | linux/windows/android | 单二进制 | 无 SQLite、无 root 必需 |

### 3.2 关键流程

**首次注册**

```text
agent: load-or-create device key (PKCS#8, 0600)
agent: nexus node id --json → NodeID, pubkeyHex
agent: POST /v1/enroll/requests {node_id, csr, roles, token}
ca:    hash token, consume, insert enroll_request(pending), audit
admin: meshctl enroll approve <id> --roles service:api
ca:    verify CSR signature/SAN/NodeID; issue cert; mark device active
agent: poll with request secret → write cert/key/meta atomically
agent: verify cert against trust bundle before install
```

**续期**

```text
agent tick(1h): if now > notBefore + 2/3*TTL:
  new key? 默认复用现有密钥（减少重装），每 90 天或疑似泄露时换钥
  POST /v1/renew (mTLS) {csr, idempotency_key}
  ca: verify chain/node/device/revocation; issue; audit
  agent: stage → fsync → rename → switch current → hook reload
```

**吊销传播**

```text
meshctl cert revoke → DB revocation + cas.crl_next_number++ 
  → 立即重建 CRL → 原子发布到 crl_dir + HTTP
  → 设备下一次 mTLS 校验拉取新 CRL（缓存 ETag/NextUpdate）
```

### 3.3 包布局

```text
github.com/medivhc/certmesh
├── cmd/
│   ├── mesh-ca/main.go          # 服务端入口（Linux 交付）
│   ├── meshctl/main.go          # 管理 CLI（本地 socket / 文件）
│   └── mesh-agent/main.go       # 设备 agent
├── internal/
│   ├── ca/                      # 根/中间初始化、签发、profile、CRL、OCSP
│   ├── cryptox/                 # 主密钥、AES-GCM 信封、Argon2id、密钥加载
│   ├── identity/                # NodeID 解析、Nexus CLI 适配、Attestor 接口
│   ├── enroll/                  # 请求/批准状态机、join token
│   ├── store/                   # Store 接口 + SQLite + migrations
│   ├── model/                   # 领域类型（Device/Cert/Revocation/...）
│   ├── api/                     # HTTP handler、wire 类型、限流、审计中间件
│   ├── trust/                   # trust bundle 构建/签名/加载
│   ├── revocation/              # CRL 构建器、OCSP responder、缓存
│   ├── agent/                   # enroll/renew/install/doctor/state
│   ├── meshnet/                 # TLS 工厂、Peer、Policy、吊销检查
│   ├── platform/                # 原子写、目录 fsync、路径、权限（build tags）
│   ├── config/                  # YAML 解析 + 校验
│   ├── telemetry/               # slog、metrics、audit
│   └── certwarden/              # 清单导出适配（不 import 对方 internal）
├── pkg/protocol/                # 可复用 wire 类型（跨仓库/示例）
├── docs/
│   ├── DESIGN.md
│   ├── PLATFORMS.md             # W-02 产出
│   └── ...
└── .github/workflows/ci.yml     # W-02 落地 §11.5
```

模块职责：

| 模块 | 职责 | 明确不负责 |
|---|---|---|
| `cmd/mesh-ca` | 进程装配、信号处理、启动自检 | 业务规则 |
| `internal/ca` | 根/中间初始化、profile、签发、CRL/OCSP 原语 | HTTP、DB、注册状态机 |
| `internal/enroll` | token 消费、请求/批准/拒绝状态机 | 证书编解码细节（委托 ca） |
| `internal/store` | SQLite schema/migrations、事务、查询 | 证书签发 |
| `internal/api` | REST、鉴权、限流、审计中间件 | 密码学操作 |
| `internal/identity` | NodeId 解析、Nexus CLI 适配、Attestor 预留 | 证书签发 |
| `internal/trust` | bundle 构建/签名/加载/根 pin 校验 | 在线签发 |
| `internal/revocation` | CRL 构建与发布、OCSP responder、缓存 | 客户端校验（在 meshnet） |
| `internal/agent` | 注册/续期/安装/doctor/状态文件 | 服务端逻辑 |
| `internal/meshnet` | TLS 工厂、Peer/Policy、吊销检查、热加载 | 签发/存储 |
| `internal/certwarden` | inventory 导出与发布适配 | 读 certwarden 内部包 |
| `internal/platform` | 原子写、目录 fsync、路径/权限（build tags） | 业务语义 |
| `pkg/protocol` | 跨进程/跨仓库 wire 类型 | 任何 `internal/*` 依赖 |

分层约束（用 `go list` 或 depguard 检查）：

- `pkg/protocol` 只依赖标准库；不得依赖 `internal/*`。
- `internal/agent` 不得 import `internal/store`、`internal/ca`（保证 Android 不带 SQLite/CA 代码）。
- `internal/meshnet` 不得 import `internal/ca`（客户端只需 trust bundle 与吊销源）。
- `internal/api` 可以 import `ca/store/enroll`；`ca` 不 import `api`。
- `internal/certwarden` 只通过 HTTP/文件交互，不 import certwarden 的任何包。

### 3.4 依赖裁决

| 依赖 | 版本 | 用途 | 理由 |
|---|---|---|---|
| Go | 1.25.0 / toolchain 1.25.5 | 语言与标准库 | 与 certwarden 对齐；`crypto/x509`、`crypto/ecdh`、`crypto/ed25519` 足够 |
| `modernc.org/sqlite` | v1.34.5 | SQLite 驱动 | 纯 Go、`CGO_ENABLED=0`、跨平台；与 certwarden 同版本，降低运维差异 |
| `gopkg.in/yaml.v3` | v3.0.1 | 配置 | 成熟、无传递依赖 |
| `golang.org/x/crypto` | v0.50.0 | `ocsp`、`argon2` | OCSP 响应构造/解析与口令派生不重复造轮子；不引入 JWT/OAuth |
| `golang.org/x/sys` | 间接 | Windows 文件/ACL 辅助 | 由 sqlite/平台代码带入，不直接扩大使用面 |

明确不引入：step-ca、cfssl、Vault SDK、lego、gRPC、JWT 库、ORM、Web 框架。理由：控制面小、协议简单、减少供应链与跨平台负担；标准库 `net/http` + `crypto/tls` 足够。

---

## 4. 关键算法/协议裁决

### 4.1 自研薄 CA vs 采用现成 CA

| 方案 | 优势 | 劣势 | 结论 |
|---|---|---|---|
| **step-ca (smallstep)** | 成熟、ACME/OCSP/轮换齐全、支持 provisioner | 自带 DB/配置/账户体系；Nexus NodeId 绑定要写外部 provisioner；部署与排障面大；Go 版本/依赖重 | ❌ v1 不采用 |
| **cfssl** | 老牌、JSON 配置、签发简单 | 维护活跃度低；无内建短寿命轮换/吊销服务；多组件 | ❌ |
| **Vault PKI** | 企业级、审计/租约/HSM | 运维重（Vault 集群/解封）；与轻量边缘部署冲突 | ❌ |
| **自研（stdlib + x/crypto/ocsp）** | 代码量可控（~3k 行核心）；NodeId/角色/两段式注册完全贴合；单二进制、无外部依赖；易测 | 需自己保证 X.509/CRL/OCSP 正确性 | ✅ **采用（D4）** |

自研边界：只实现 RFC 5280 的必要子集 + RFC 6960 的单证书查询；不实现 ACME、不实现属性证书、不做跨 CA 信任图。所有 ASN.1 编解码走标准库，**不手写 DER**。

### 4.2 签名算法与密钥

| 对象 | 算法 | 理由 |
|---|---|---|
| 根 CA | ECDSA P-384 + SHA-384 | 广泛支持、签名短、10 年寿命下安全余量足；比 RSA-4096 快 |
| 中间 CA | ECDSA P-384 + SHA-384 | 与根一致；3 年 |
| OCSP responder | ECDSA P-256 + SHA-256 | 90 天短期委派；够快 |
| 设备/管理员叶子 | Ed25519 | 与 Nexus 身份一致；密钥小、签名快、无随机数陷阱 |
| 服务叶子（默认） | Ed25519 | 同上；TLS 1.3 原生支持 |
| 服务叶子（兼容） | ECDSA P-256 + SHA-256 | 给必须 TLS 1.2 或旧客户端的服务 |

被否决：

- **RSA 叶子**：体积大、握手慢、与 Nexus 身份不一致；兼容性可用 ECDSA P-256 覆盖。
- **根用 Ed25519**：并非不安全，但部分企业审计/HSM 对 Ed25519 支持弱；P-384 兼容性更好。
- **所有叶子统一 P-256**：失去与 Nexus 的算法一致性，且 Ed25519 更简单。

### 4.3 CSR 校验（签发前强制）

1. PEM 解码唯一一个 `CERTIFICATE REQUEST`；拒绝额外块。
2. `CheckSignature()` 必须通过。
3. 公钥算法必须是 profile 允许的（device/service 默认 Ed25519；兼容 profile P-256）。
4. CSR subject 必须为空或只含 CN=NodeId/服务名；**不允许** CSR 自带 SAN 作为最终 SAN（SAN 由 CA 生成），避免请求方注入。`service` profile 的 `service_name` 必须是合法 DNS 名（小写、无通配符、长度 ≤253），且匹配配置的命名空间白名单；`admin` profile 的 `name` 只允许 `[a-z0-9][a-z0-9._-]{0,63}`。
5. 请求的 NodeId 必须与 CSR CN / 请求体一致，且符合 §2.3 规范形式。
6. 角色只能来自批准结果，不能来自 CSR。
7. 私钥强度：P-256 必须由 `elliptic.P256()` 生成（拒绝自定义曲线参数）；Ed25519 公钥长度必须 32 字节。
8. 有效期：`NotBefore = now - 5m`，`NotAfter = NotBefore + profile.TTL`，且不得超过中间 CA 的 `NotAfter`。

### 4.4 吊销机制裁决

| 维度 | CRL | OCSP |
|---|---|---|
| 实时性 | 分钟级（10 分钟发布） | 秒级 |
| 可用性 | 可缓存/可离线分发 | 依赖 responder |
| 隐私 | 批量下载，无查询泄露 | 查询泄露“某证书被查” |
| 体积 | 随吊销量增长（v1 上限 10 万条，约数 MB） | 单条小 |
| 客户端复杂度 | 低（解析+缓存） | 中（请求构造/签名校验） |
| Go 支持 | `x509.ParseRevocationList` | `x/crypto/ocsp` |

裁决（D7）：

- **CRL 是主路径**：`meshnet` 默认 `revocation: crl`；`mesh-ca` 每 10 分钟发布，吊销动作立即触发；`nextUpdate=+30m`。
- **OCSP 是辅助**：管理面/关键服务可配 `ocsp`；响应缓存 5 分钟；只支持单证书、无 nonce；responder 证书 90 天轮换。
- **软失败边界**：默认 `soft`，但只允许在 `now <= thisUpdate + 2*nextUpdate` 且签名/编号校验通过时放行；超过窗口按失败处理。`strict` 模式一律拒绝。
- **回滚防护**：客户端记录见过的最大 CRL Number；收到更小号视为攻击/配置错误，拒绝并告警。
- **不做 delta CRL**：v1 吊销量小，全量更简单、更不容易错。

### 4.5 Trust bundle 与清单签名

`trust-bundle.json`（同时提供 PEM）：

```json
{
  "schema": "mesh.trust.v1",
  "version": 7,
  "trust_domain": "mesh.internal",
  "roots": [{"subject": "...", "pem": "...", "sha256": "..."}],
  "intermediates": [{"subject": "...", "serial": "...", "not_after": "...", "pem": "...", "sha256": "..."}],
  "crl": {"issuer_id": "...", "url": "http://.../v1/crl/....crl", "number": 42},
  "ocsp": {"url": "http://.../v1/ocsp"},
  "issued_at": "2026-12-13T00:00:00Z"
}
```

- 清单由**根私钥**签名（离线）：`manifest.sig` 为对规范化 JSON 的 Ed25519/ECDSA 签名；签名公钥随包分发（或 pinned）。
- **根指纹必须带外固定**：agent 配置 `trust_root_pin`（SHA-256）或编译内置初始 bundle；bundle 内的根必须与 pin 一致，否则整包拒绝。否则攻击者可同时替换 bundle 与清单签名，签名校验毫无意义。
- `version` 单调递增；agent 只接受更高版本，防止降级。
- bundle 同时落盘到 `trust/` 目录 + 通过 `GET /v1/trust` 提供（ETag = 版本号）。
- 轮换中间 CA 时：新 bundle 先发布 → 观察期 ≥7 天 → 新签发切新中间 → 旧中间到期移除。

### 4.6 API 与 wire 类型

统一约定：

- JSON（`application/json`），字段 `snake_case`，时间 RFC3339 UTC。
- 错误体：`{"schema":"mesh.error.v1","code":"...","message":"...","request_id":"..."}`。
- 认证：除注册/健康检查/CRL/OCSP 外，一律 mTLS；管理面额外允许 Unix socket（文件权限 0600）。
- 幂等：写操作支持 `Idempotency-Key`（UUID），24h 去重。
- 版本：URL `/v1/...`；`schema` 字段用于未来兼容。

| 方法 | 路径 | 认证 | 说明 |
|---|---|---|---|
| POST | `/v1/enroll/requests` | join token | 创建注册请求 |
| GET | `/v1/enroll/requests/{id}` | request secret | 查询状态/领取证书 |
| POST | `/v1/enroll/requests/{id}/approve` | admin mTLS / socket | 批准并签发 |
| POST | `/v1/enroll/requests/{id}/deny` | admin | 拒绝 |
| POST | `/v1/renew` | mTLS（含宽限期） | 续期 |
| POST | `/v1/revoke` | admin | 吊销（serial 或 node_id） |
| GET | `/v1/crl/{issuer_id}.crl` | 无（公开只读） | CRL（PEM/DER，按 Accept） |
| POST | `/v1/ocsp` | 无（公开只读） | OCSP（DER） |
| GET | `/v1/trust` | 无 | trust bundle + ETag |
| GET | `/v1/inventory` | viewer/admin | 证书清单（联动） |
| GET | `/healthz` `/readyz` `/metrics` | 内网 | 运维 |

注册请求体：

```json
{
  "schema": "mesh.enroll.request.v1",
  "node_id": "node-icdxzrj5vkkf3xsvjd52bbyftdr6xsjmp6kgq2mzuvvpckbichya",
  "csr_pem": "-----BEGIN CERTIFICATE REQUEST-----...",
  "profile": "device",
  "roles": ["agent-runtime"],
  "client": {"version": "0.1.0", "os": "linux", "arch": "amd64"}
}
```

签发响应：

```json
{
  "schema": "mesh.cert.v1",
  "cert_id": "cert_...",
  "serial": "3f2a...",
  "profile": "device",
  "subject": "node-...",
  "node_id": "node-...",
  "roles": ["agent-runtime"],
  "cert_pem": "...",
  "chain_pem": "...",
  "trust_bundle_pem": "...",
  "not_before": "2026-12-13T00:00:00Z",
  "not_after": "2026-12-16T00:00:00Z",
  "fingerprint_sha256": "..."
}
```

### 4.7 幂等、重放与时钟

- 注册：token 单次消费在同一事务内完成；CSR 哈希与请求体绑定。
- 续期：`Idempotency-Key` 命中返回原证书（同一 serial），避免网络重试导致双签。
- 吊销：按 serial 幂等；不同原因重复吊销保留首次。
- 时钟：`NotBefore` 回拨 5 分钟；TLS 校验允许 5 分钟偏差；OCSP 响应 `thisUpdate` 回拨 5 分钟。
- nonce/secret 一律 `crypto/rand`，长度 ≥32 字节；日志中只出现哈希前缀。

### 4.8 失败处理

| 失败 | 行为 |
|---|---|
| CSR 非法/公钥不匹配 | 400/422，不落库，审计 |
| token 过期/已用 | 401，审计；提示重新申请 |
| 批准前设备离线 | pending 保留 24h；设备轮询恢复后领取 |
| 续期时旧证书已吊销 | 403，设备进入 `revoked`，停止重试并告警 |
| CA 私钥不可解密 | 启动失败（`readyz=false`），不进入半可用状态 |
| CRL 文件写失败 | 保留旧 CRL，指标 `crl_publish_errors_total++`；吊销仍写库并在下一周期重试 |
| 磁盘满/DB 锁超时 | 请求 503 + `Retry-After`；不返回部分证书 |
| 时钟严重漂移 | 启动自检告警；签发仍按服务端时钟 |

---

## 5. 存储设计

### 5.1 不变式

1. **私钥不入库**：DB 只有路径与包装方式；明文私钥只在签发/加载瞬间存在于内存。
2. **证书不可变**：一次签发一行；续期是新行，旧行只改 `status/replaced_by`。
3. **每个设备+profile 最多一张 active 证书**：部分唯一索引兜底。
4. **serial 全局唯一**：唯一索引 + 随机 128-bit。
5. **吊销不可逆**：`revocations` 只插入；重复吊销幂等。
6. **CRL Number 单调**：`cas.crl_next_number` 在事务内自增；发布历史可追溯。
7. **先文件后 DB**：证书/CRL/trust 文件 fsync + rename 成功后再写库；崩溃最多留孤儿文件，不会出现“DB 指向缺失文件”。
8. **审计只追加**：`audit_log` 不更新/不删除（保留 ≥180 天）。
9. **时间统一 UTC RFC3339 文本**：SQLite 可直接排序/比较。
10. **外键开启**：`PRAGMA foreign_keys=ON`；WAL + `busy_timeout=5000`。

### 5.2 SQLite schema（v1）

```sql
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
PRAGMA busy_timeout = 5000;
PRAGMA synchronous = NORMAL;

CREATE TABLE IF NOT EXISTS schema_migrations (
  version    INTEGER PRIMARY KEY,
  applied_at TEXT NOT NULL
);

-- CA（根只在离线机；服务器库只登记公开信息 + 中间私钥路径）
CREATE TABLE IF NOT EXISTS cas (
  id               TEXT PRIMARY KEY,
  kind             TEXT NOT NULL CHECK (kind IN ('root','intermediate','ocsp-responder')),
  parent_id        TEXT REFERENCES cas(id),
  subject          TEXT NOT NULL,
  key_alg          TEXT NOT NULL CHECK (key_alg IN ('ecdsa-p384','ecdsa-p256','ed25519')),
  cert_pem_path    TEXT NOT NULL,
  key_enc_path     TEXT NOT NULL DEFAULT '',   -- 根在离线机；服务器为空
  serial           TEXT NOT NULL UNIQUE,
  fingerprint_sha256 TEXT NOT NULL UNIQUE,
  not_before       TEXT NOT NULL,
  not_after        TEXT NOT NULL,
  status           TEXT NOT NULL DEFAULT 'active'
                   CHECK (status IN ('active','retired','revoked')),
  crl_next_number  INTEGER NOT NULL DEFAULT 1,
  created_at       TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_cas_one_intermediate
  ON cas(kind) WHERE kind = 'intermediate' AND status = 'active';
CREATE UNIQUE INDEX IF NOT EXISTS idx_cas_one_root
  ON cas(kind) WHERE kind = 'root' AND status = 'active';
CREATE UNIQUE INDEX IF NOT EXISTS idx_cas_one_ocsp
  ON cas(kind) WHERE kind = 'ocsp-responder' AND status = 'active';

-- 设备（主体）
CREATE TABLE IF NOT EXISTS devices (
  id             TEXT PRIMARY KEY,
  node_id        TEXT NOT NULL UNIQUE,
  display_name   TEXT NOT NULL DEFAULT '',
  current_key_hex TEXT NOT NULL DEFAULT '',     -- 最近一次批准的公钥（hex）
  status         TEXT NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending','active','suspended','revoked')),
  roles_json     TEXT NOT NULL DEFAULT '[]',
  enrolled_at    TEXT,
  last_seen_at   TEXT,
  revoked_at     TEXT,
  metadata_json  TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);

-- 一次性 join token（只存哈希）
CREATE TABLE IF NOT EXISTS join_tokens (
  id               TEXT PRIMARY KEY,
  token_hash       BLOB NOT NULL UNIQUE,
  label            TEXT NOT NULL DEFAULT '',
  max_uses         INTEGER NOT NULL DEFAULT 1,
  used_count       INTEGER NOT NULL DEFAULT 0,
  bound_node_id    TEXT NOT NULL DEFAULT '',
  bound_pubkey_hex TEXT NOT NULL DEFAULT '',
  default_profile  TEXT NOT NULL DEFAULT 'device',
  default_roles_json TEXT NOT NULL DEFAULT '[]',
  expires_at       TEXT NOT NULL,
  revoked_at       TEXT,
  created_by       TEXT NOT NULL,
  created_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tokens_expiry ON join_tokens(expires_at);

-- 注册请求
CREATE TABLE IF NOT EXISTS enroll_requests (
  id             TEXT PRIMARY KEY,
  node_id        TEXT NOT NULL,
  csr_pem        TEXT NOT NULL,
  csr_sha256     TEXT NOT NULL,
  leaf_pubkey_hex TEXT NOT NULL,
  token_id       TEXT NOT NULL REFERENCES join_tokens(id),
  profile        TEXT NOT NULL DEFAULT 'device',
  service_name   TEXT NOT NULL DEFAULT '',
  roles_json     TEXT NOT NULL DEFAULT '[]',
  status         TEXT NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending','approved','denied','expired')),
  request_secret_hash BLOB NOT NULL,
  requested_at   TEXT NOT NULL,
  decided_at     TEXT,
  decided_by     TEXT NOT NULL DEFAULT '',
  deny_reason    TEXT NOT NULL DEFAULT '',
  cert_id        TEXT REFERENCES certs(id),
  remote_addr    TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_enroll_one_pending
  ON enroll_requests(node_id) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_enroll_status ON enroll_requests(status, requested_at);

-- 已签发证书
CREATE TABLE IF NOT EXISTS certs (
  id                 TEXT PRIMARY KEY,
  device_id          TEXT NOT NULL REFERENCES devices(id),
  issuer_ca_id       TEXT NOT NULL REFERENCES cas(id),
  profile            TEXT NOT NULL,
  subject            TEXT NOT NULL,
  serial             TEXT NOT NULL UNIQUE,
  fingerprint_sha256 TEXT NOT NULL UNIQUE,
  key_alg            TEXT NOT NULL,
  pem_path           TEXT NOT NULL,
  chain_pem_path     TEXT NOT NULL,
  roles_json         TEXT NOT NULL DEFAULT '[]',
  not_before         TEXT NOT NULL,
  not_after          TEXT NOT NULL,
  status             TEXT NOT NULL DEFAULT 'active'
                     CHECK (status IN ('active','superseded','revoked','expired')),
  issued_at          TEXT NOT NULL,
  revoked_at         TEXT,
  replaced_by        TEXT REFERENCES certs(id),
  enroll_request_id  TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_certs_one_active
  ON certs(device_id, profile) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS idx_certs_not_after ON certs(not_after);
CREATE INDEX IF NOT EXISTS idx_certs_device ON certs(device_id, issued_at DESC);

-- 吊销（只插入）
CREATE TABLE IF NOT EXISTS revocations (
  id          TEXT PRIMARY KEY,
  cert_id     TEXT NOT NULL UNIQUE REFERENCES certs(id),
  serial      TEXT NOT NULL UNIQUE,
  reason_code INTEGER NOT NULL,
  revoked_at  TEXT NOT NULL,
  actor       TEXT NOT NULL,
  note        TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_revocations_at ON revocations(revoked_at);

-- CRL 发布历史
CREATE TABLE IF NOT EXISTS crl_publications (
  id            TEXT PRIMARY KEY,
  issuer_ca_id  TEXT NOT NULL REFERENCES cas(id),
  number        INTEGER NOT NULL,
  this_update   TEXT NOT NULL,
  next_update   TEXT NOT NULL,
  entry_count   INTEGER NOT NULL,
  pem_path      TEXT NOT NULL,
  sha256        TEXT NOT NULL,
  published_at  TEXT NOT NULL,
  UNIQUE (issuer_ca_id, number)
);
CREATE INDEX IF NOT EXISTS idx_crl_issuer ON crl_publications(issuer_ca_id, number DESC);

-- trust bundle 版本
CREATE TABLE IF NOT EXISTS trust_bundles (
  id              TEXT PRIMARY KEY,
  version         INTEGER NOT NULL UNIQUE,
  bundle_pem_path TEXT NOT NULL,
  manifest_json   TEXT NOT NULL,
  manifest_sig    TEXT NOT NULL,
  sha256          TEXT NOT NULL,
  created_at      TEXT NOT NULL,
  active          INTEGER NOT NULL DEFAULT 0 CHECK (active IN (0,1))
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_trust_one_active
  ON trust_bundles(active) WHERE active = 1;

-- 审计（只追加）
CREATE TABLE IF NOT EXISTS audit_log (
  id          TEXT PRIMARY KEY,
  at          TEXT NOT NULL,
  actor       TEXT NOT NULL,
  action      TEXT NOT NULL,
  target_type TEXT NOT NULL DEFAULT '',
  target_id   TEXT NOT NULL DEFAULT '',
  detail_json TEXT NOT NULL DEFAULT '{}',
  remote_addr TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_log(at);
CREATE INDEX IF NOT EXISTS idx_audit_target ON audit_log(target_type, target_id, at);

-- certwarden 统一视图映射（可选）
CREATE TABLE IF NOT EXISTS certwarden_links (
  cert_id          TEXT PRIMARY KEY REFERENCES certs(id) ON DELETE CASCADE,
  warden_cert_id   TEXT NOT NULL DEFAULT '',
  warden_fingerprint TEXT NOT NULL DEFAULT '',
  last_synced_at   TEXT NOT NULL
);
```

迁移：`internal/store/migrations/0001_init.sql`，启动时在事务内按 `schema_migrations` 逐条应用；只前进不回滚（回滚用备份恢复）。

### 5.3 文件布局与原子写

```text
/var/lib/certmesh/                     (0700, certmesh:certmesh)
├── certmesh.db                        (0600)
├── certmesh.db-wal / -shm
├── ca/
│   ├── intermediate/
│   │   ├── int.crt.pem                (0644)
│   │   ├── int.key.enc                (0600, CM1.<kid>.<nonce>.<ct>)
│   │   └── ocsp.key.enc               (0600)
│   └── root/root.crt.pem              (0644；根私钥不在此机器)
├── certs/<YYYY>/<MM>/<cert_id>/
│   ├── cert.pem
│   ├── chain.pem
│   └── meta.json
├── crl/<issuer_id>.crl.pem
├── trust/
│   ├── trust-bundle-v<N>.pem
│   ├── trust-bundle-v<N>.json
│   ├── manifest.sig
│   └── current -> trust-bundle-v<N>.json   (Unix 符号链接；Windows 用副本+指针文件)
├── audit/audit-YYYYMM.jsonl           (可选镜像，库仍是权威)
└── acme/                              (不使用)
```

原子写序列：

1. 在目标目录创建临时文件（`os.CreateTemp(dir, ".tmp-*")`），权限 0600。
2. 写入 + `f.Sync()`。
3. `os.Rename(tmp, final)`。
4. Unix：`platform.SyncDir(dir)`；Windows：无目录 fsync，退化为 rename + 句柄 flush，文档标注崩溃窗口。
5. 目录/文件权限：Unix 0700/0600；Windows 用继承 ACL + 显式拒绝 Everyone 读（W-02 实现，失败则只告警）。

### 5.4 备份、恢复、GC 与迁移

- **备份**：`meshctl backup create --out <tar.gz>` 打包 DB（用 SQLite Online Backup API 或 `VACUUM INTO`）+ 加密后的中间/OCSP 密钥 + 证书/CRL/trust 文件 + `MANIFEST.sha256`。备份包用**独立口令**（Argon2id + AES-256-GCM）加密；主密钥另行离线备份，二者分开保管，避免“包与钥匙同丢”。
- **恢复**：停服 → 校验 manifest → 解包到空目录 → `meshctl doctor --restore-check` → 启动。恢复后 CRL Number 继续递增（从 DB 读），禁止回退。
- **根密钥备份**：离线机导出两份加密文件（Argon2id + AES-256-GCM），异地保管；恢复演练每半年一次。
- **GC**：过期证书行保留 1 年；证书文件保留到过期后 90 天；CRL 历史保留 100 版；审计保留 ≥180 天；pending 请求 24h 过期。GC 只删文件/历史，不删吊销记录（直到证书过期 +7 天）。
- **迁移**：`schema_migrations` + 事务；大表变更用“新表 + 复制 + rename”。v1 不支持降级。

---

## 6. 服务端设计（mesh-ca）

### 6.1 组件

```text
cmd/mesh-ca
  ├── config.Load + validate
  ├── telemetry.Init (slog JSON + metrics)
  ├── store.Open (sqlite, migrate)
  ├── cryptox.LoadMasterKey → ca.LoadIntermediate
  ├── revocation.Publisher (CRL 周期 + 事件触发)
  ├── api.Server (mTLS + public read-only + admin socket)
  └── signal handling (SIGTERM: 停止接单 → 等 in-flight → 关闭 DB)
```

启动自检（`readyz` 依据）：

- 中间 CA 证书与私钥匹配、未过期、链到配置的根、`IsCA`、`KeyUsageCertSign`。
- CRL 可读且编号 ≥ 库中最大值。
- trust bundle 版本 ≥ 1 且签名可验。
- DB 可写（`PRAGMA quick_check` 抽样）。
- 磁盘剩余 ≥ 1GiB（可配）。

### 6.2 签发状态机

```text
enroll_request:
  pending ──approve──▶ approved（同事务写 certs + devices.active）
     │                     │
     ├──deny──▶ denied     └── 文件写失败 → 回滚事务，保持 pending
     └──24h──▶ expired

cert:
  active ──renew──▶ superseded(旧行, replaced_by=新行) + active(新行)
     ├──revoke──▶ revoked
     └──过期──▶ expired（定时任务）
```

创建注册请求时即 upsert `devices(status='pending')`，保证批准前就能在管理面看到设备；批准成功才置 `active`。`superseded` 只表示“不是当前证书”，不代表失效：旧证书在 `not_after` 前仍可通过 `meshnet` 校验（吊销除外）。

事务边界：

1. 校验（纯内存）。
2. 生成密钥/证书（中间私钥签名）。
3. 写证书文件（fsync）。
4. DB 事务：插入 cert、更新 device/request、审计。
5. 若步骤 4 失败：删除刚写文件（best-effort），返回 500。

### 6.3 CRL 发布

- 触发：每 10 分钟 + 吊销后立即 + 中间 CA 轮换。
- 内容：该中间 CA 下所有 `revoked` 且未过期（+7d）的 serial；`thisUpdate=now-5m`，`nextUpdate=+30m`。
- 编号：`cas.crl_next_number` 在事务内 +1；**允许跳号但绝不回退**。若文件发布失败，保留旧 CRL 文件并告警，下一轮用同一或更大编号重试（客户端只要求严格递增，不要求连续）。
- 输出：PEM + DER 双份；HTTP 支持 `If-None-Match`（ETag=number）与 `Cache-Control: public, max-age=300`。
- 校验：发布前 `x509.ParseRevocationList` 自检；发布后记录 sha256 到 `crl_publications`。

### 6.4 OCSP responder（简化）

- 端点：`POST /v1/ocsp`，`Content-Type: application/ocsp-request`。
- 支持：单证书 `CertID`（SHA-1 或 SHA-256），不支持的 hash/多请求 → `malformedRequest`。
- 签名：OCSP responder 证书（EKU `OCSPSigning`，由中间 CA 签）。
- 状态：`good` / `revoked`（含时间与原因）/ `unknown`；`nextUpdate=+1h`；缓存 5 分钟。
- 不做 nonce 回显（避免放大），文档说明。
- 访问日志只记录 serial 哈希前缀，不记完整 serial（降低泄露面）。

### 6.5 管理面与鉴权

- **Unix socket**：`/run/certmesh/mesh-ca.sock`，0600；`meshctl` 默认走它；同机运维无需证书。
- **远程管理**：mTLS + `admin` 角色（URI SAN `role/admin`）；所有写操作审计。
- **只读 viewer**：`role/viewer` 可读 inventory/证书列表，不可吊销/批准。
- **无密码登录**：不引入用户名/密码；身份即证书/本地 socket。
- **批准权限**：`admin` 可批准任意 profile；`role/enroll-approver` 只能批准 `device`/`service`，不能批准 `admin`。
- **管理员证书**：只能由本地 socket 的 `meshctl admin issue --csr ... --node-id ... --name ...` 签发（12h，不提供续期）；私钥在管理员机器用 `meshctl keygen` 生成，只把 CSR 交给服务端。远程 API 不暴露 admin profile，避免提权链。
- **审计字段**：actor（证书指纹或 `unix:<uid>`）、action、target、detail、remote_addr、时间；审计写失败则请求失败（fail-closed）。

### 6.6 配置（示例）

```yaml
listen: "0.0.0.0:8443"
public_listen: "0.0.0.0:8080"       # CRL/OCSP/trust（只读）
admin_socket: "/run/certmesh/mesh-ca.sock"
data_dir: "/var/lib/certmesh"

trust_domain: "mesh.internal"
ca_host: "mesh-ca.mesh.internal:8080"

profiles:
  device:
    ttl: 72h
    key_alg: ed25519
    allow_renew_after_expiry: 168h
  service:
    ttl: 168h
    key_alg: ed25519
  service-ecdsa-p256:
    ttl: 168h
    key_alg: ecdsa-p256
  admin:
    ttl: 12h
    key_alg: ed25519
    allow_renew: false

crl:
  publish_interval: 10m
  next_update: 30m
  max_entries: 100000

ocsp:
  enabled: true
  cache_ttl: 5m
  responder_ttl: 2160h

enrollment:
  auto_approve: false
  token_ttl: 15m
  pending_ttl: 24h
  max_roles: 8

publish:
  dir: "/var/lib/certmesh/publish"    # inventory.json 供 certwarden 看板
  interval: 1m

trust:
  root_pin_sha256: "<hex>"             # 根证书 SHA-256，带外固定

master_key:
  file: "/etc/certmesh/master.key"    # 0600；或 env MESH_MASTER_KEY
  key_id: "v1"
```

### 6.7 可观测性

指标（Prometheus）：

```text
certmesh_issue_total{profile,result}
certmesh_renew_total{profile,result}
certmesh_revoke_total{reason}
certmesh_enroll_pending
certmesh_crl_number{issuer}
certmesh_crl_age_seconds{issuer}
certmesh_ocsp_requests_total{status}
certmesh_http_requests_total{route,code}
certmesh_http_request_duration_seconds{route}
certmesh_db_busy_total
```

日志：`slog` JSON；字段 `ts,level,msg,request_id,actor,action,target,serial_prefix,remote_addr`；**禁止**记录私钥、token 明文、完整 CSR。

告警建议：中间 CA <90 天到期、CRL 年龄 >2×nextUpdate、pending 注册 >10、签发失败率 >5%、磁盘 <10%。

---

## 7. 设备 Agent 设计

### 7.1 状态机

```text
uninitialized
   │ 生成/加载设备密钥
   ▼
unenrolled ──enroll request──▶ pending_approval
   ▲                                │ approved
   │ denied/expired                 ▼
   └──────────────────────────── active
                                    │ TTL*2/3
                                    ▼
                                 renewing ──fail──▶ degraded（退避重试）
                                    │ ok
                                    ▼
                                  active
   revoked（服务端 403/已吊销）◀── active：停止使用证书，告警，等待人工解封/重新注册
```

- 重试：指数退避 30s → 1m → 5m → 15m → 1h（上限），带 ±20% 抖动。
- 状态文件：`state.json`（含 node_id、cert_id、serial、not_after、last_error、server_url），原子写。
- 密钥：`device.key`（PKCS#8 PEM，0600）；默认复用，`--rotate-key` 或每 90 天换钥并重签（配置可调）。
- 证书：`current/cert.pem`、`current/chain.pem`、`current/trust.pem`；`previous/` 保留上一版；切换用 `current` 指针（Unix 符号链接 / Windows `current.txt`）。

### 7.2 平台差异

| 项 | linux | windows | android (Termux) |
|---|---|---|---|
| 配置 | `/etc/certmesh/agent.yaml` | `C:\ProgramData\certmesh\agent.yaml` | `$PREFIX/etc/certmesh/agent.yaml` 或 `~/.config/certmesh/` |
| 状态 | `/var/lib/certmesh-agent` | `C:\ProgramData\certmesh\state` | `~/.local/state/certmesh` |
| 证书输出 | `/var/lib/certmesh-agent/certs` | `C:\ProgramData\certmesh\certs` | `~/.local/state/certmesh/certs` |
| 服务化 | systemd unit | Windows 服务（`svc.Run`，W-02 可先用任务计划） | Termux 前台/`termux-services` |
| 私钥保护 | 0600 + 目录 0700 | ACL（继承 + 显式） | 0600；无系统 keystore 集成 |
| 信任库 | 写 PEM，不自动改系统库 | 写 PEM；可选 `certutil` 文档化 | **不写系统库**；App 用 PEM |
| 原子目录同步 | `SyncDir` | 无（rename + flush） | 同 Unix |
| 重载钩子 | systemd/命令 | exe/bat/PowerShell | 默认关闭 |

实现约束：

- `internal/agent` 只依赖 `pkg/protocol`、`internal/identity`、`internal/meshnet`、`internal/platform`、`internal/cryptox`（仅密钥编码，不依赖 CA/DB）。
- 所有平台差异放 `internal/platform` / `cmd/mesh-agent/*_unix.go|*_windows.go|*_android.go`，用 build tags；禁止在业务代码里散落 `runtime.GOOS`。
- Android 上 `os.UserHomeDir()` 可能不可靠；优先 `$HOME`，回退 `$PREFIX/var/lib/certmesh`，再回退当前目录并报错提示。

### 7.3 续期与不中断

- 触发点：`notBefore + 2/3*(notAfter-notBefore)`，每 15 分钟检查一次；抖动 ±10% 避免全网同刻。
- 续期前自检：证书文件与私钥匹配、链完整、trust bundle 版本未过期。
- 安装顺序：写 `staging/` → 校验新证书（链、SAN、私钥匹配）→ fsync → 重命名到 `current/` → 调 reload hook（argv 数组、白名单、超时 30s）→ 失败则回滚 `previous/`。
- reload hook 默认不经过 shell；只允许配置中列出的可执行文件；输出截断 4KB 进日志。
- 连续 3 次续期失败：指标 + 日志告警；剩余寿命 <10% 时每分钟重试。

### 7.4 离线与降级

- 断网：继续使用现有证书直到过期；续期失败进入 `degraded`，不删除可用证书。
- 服务端不可达但证书仍有效：服务继续跑；agent 退避重试。
- 证书过期且超出宽限期：agent 停止把证书标记为可用（`meshnet` 加载时校验），业务应失败关闭；提供 `--allow-expired-dev` 仅开发用。
- trust bundle：优先用本地缓存；缓存缺失时用编译内置的初始 bundle（由构建注入，W-02 定义 `-ldflags` 变量）；两者都无则拒绝启动 mTLS。

### 7.5 doctor

`mesh-agent doctor` 检查并输出人类可读 + `--json`：

- 配置路径/权限、data_dir 可写。
- 设备密钥存在且可解析、证书与私钥匹配。
- NodeId 与 `nexus node id --json` 一致（若可用）。
- 证书链可验、剩余寿命、是否已吊销（查 CRL/OCSP）。
- 服务端可达性、TLS 握手、时间偏差（>5m 警告）。
- trust bundle 版本与签名。
- 退出码：0 正常，1 警告，2 失败。

---

## 8. 服务接入（meshnet）

### 8.1 TLS 工厂

```go
cfg, err := meshnet.ServerTLS(meshnet.Config{
    CertFile:      "/var/lib/certmesh-agent/certs/current/cert.pem",
    KeyFile:       "/var/lib/certmesh-agent/certs/current/key.pem",
    TrustBundle:   "/var/lib/certmesh-agent/certs/current/trust.pem",
    Revocation:    meshnet.RevocationCRL,
    CRLURL:        "http://mesh-ca.mesh.internal:8080/v1/crl/int-1.crl",
    Strict:        true,
    Policy:        meshnet.Policy{AllowRoles: []string{"agent-runtime"}},
})
srv := &http.Server{Addr: ":9443", TLSConfig: cfg}
```

实现要点：

- `MinVersion = tls.VersionTLS13`（`service-ecdsa-p256` 可配 `TLS12`）。
- `ClientAuth = tls.RequireAndVerifyClientCert`；`ClientCAs` = bundle 中间池（根也加入）。
- `VerifyConnection` 里做**完整**校验（链 + NodeId + 角色 + 吊销 + 策略）；`InsecureSkipVerify` 永不开启，仅用 `VerifyPeerCertificate` 做增量检查。
- 吊销源接口化：`CRLSource`（HTTP/文件，缓存 ETag/NextUpdate）与 `OCSPSource`（HTTP，缓存 5m）。
- 失败原因分类返回：`ErrUntrustedChain`、`ErrNodeIDMismatch`、`ErrRevoked`、`ErrPolicyDenied`、`ErrRevocationUnavailable`；日志含 peer NodeId 与原因，不含完整证书。
- 连接复用：`tls.Config` 可安全并发复用；CRL 缓存用 `sync.Map` + 单飞（singleflight 自实现，避免新依赖）。

### 8.2 Peer 提取与授权

```go
type Peer struct {
    NodeID   string
    Roles    []string
    Service  string
    Serial   string
    NotAfter time.Time
    Profile  string
}

func PeerFromContext(ctx context.Context) (Peer, bool)
```

- 在 `VerifyConnection` 成功后把 `Peer` 放入连接上下文（通过 `tls.Config` 的 `GetConfigForClient`/`VerifyConnection` + `http.Server.ConnContext` 组合；示例代码在 W-13）。
- HTTP 中间件：`meshnet.RequireRole("admin")`、`meshnet.RequireNode(nodeID)`。
- gRPC 用户可用 `peer.FromContext` 适配；v1 只提供 TLS 层，不绑定框架。

### 8.3 示例（agent-runtime / api）

```go
// 服务端
tlsCfg, _ := meshnet.ServerTLS(meshnet.Config{
    CertFile: certPath, KeyFile: keyPath, TrustBundle: trustPath,
    Revocation: meshnet.RevocationCRL, CRLURL: crlURL, Strict: true,
    Policy: meshnet.Policy{AllowRoles: []string{"agent-runtime"}},
})
httpSrv := &http.Server{Addr: ":9443", TLSConfig: tlsCfg, Handler: mux}

// 客户端
tlsCfg, _ := meshnet.ClientTLS(meshnet.Config{
    CertFile: certPath, KeyFile: keyPath, TrustBundle: trustPath,
    ServerName: "api.mesh.internal",
    Revocation: meshnet.RevocationCRL, CRLURL: crlURL, Strict: true,
})
client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
```

W-13 交付两个可运行示例 + 一段 10 分钟接入文档；不修改业务仓库的 main，只提供 patch/示例目录。

### 8.4 热加载

- 证书文件变化：`meshnet.Reloader` 监听文件 mtime（轮询 30s，避免 fsnotify 依赖），原子替换 `tls.Config.GetCertificate` 返回值。
- 旧连接不强制断开；新连接用新证书；吊销检查使用最新 CRL。
- 若新证书校验失败：保留旧证书并告警，不进入半坏状态。

---

## 9. 与 certwarden 联动（W-14）

### 9.1 边界

| 维度 | certwarden | certmesh |
|---|---|---|
| 主体 | 公网域名 | 设备 NodeId / 内部服务名 |
| 签发 | ACME（LE/ZeroSSL 等） | 私有 CA |
| 生命周期 | 30 天续期 | 72h/7d 短寿命 |
| 私钥 | 服务端加密托管、分发给 agent | 设备本地生成，不托管 |
| 信任 | 公网浏览器/系统信任库 | 私有 trust bundle |
| 看板 | 公网证书到期 | 内部证书到期/吊销 |

**不共享**：数据库、私钥、token、CA 私钥；不互相 import `internal`；不做跨库事务。

### 9.2 统一清单模型

`mesh.inventory.v1`：

```json
{
  "schema": "mesh.inventory.v1",
  "generated_at": "2026-12-13T00:00:00Z",
  "trust_bundle_version": 7,
  "items": [
    {
      "source": "internal",
      "kind": "device",
      "id": "cert_01...",
      "node_id": "node-...",
      "subject": "node-...",
      "names": ["node-..."],
      "issuer": "certmesh intermediate",
      "serial": "3f2a...",
      "not_before": "2026-12-13T00:00:00Z",
      "not_after": "2026-12-16T00:00:00Z",
      "status": "active",
      "fingerprint_sha256": "..."
    }
  ]
}
```

发布方式（二选一，默认 A）：

- **A. 文件发布**：每 1 分钟原子写 `publish/inventory.json`（可指向 Nexus 工作区 page-dir，复用 certwarden 的静态发布习惯）；certwarden 看板读取该文件。
- **B. HTTP 拉取**：certwarden 以 `viewer` 证书 `GET /v1/inventory`；适合跨机。

约束：清单只含公开信息（无 CSR、无私钥、无 token）；`status` 取 `active|superseded|revoked|expired`（`superseded` 表示轮换重叠期，证书仍有效，看板显示为“重叠期”）；保留最近 90 天已吊销条目，便于看板展示。

### 9.3 联调验收

- certwarden 看板同时显示公网证书与内部证书，字段可区分 `source`。
- 内部证书吊销后 ≤2 分钟在看板可见（文件发布周期 1 分钟 + 读取）。
- 断链/文件缺失不影响 certwarden 主流程（看板降级显示“内部清单不可用”）。

---

## 10. Go 接口草案

> 目标：W-02 可据此建包/建类型；W-10…W-13 只填实现，不改签名（除非在 PR 里说明）。

### 10.1 `pkg/protocol`

```go
package protocol

const (
    SchemaEnrollRequest = "mesh.enroll.request.v1"
    SchemaCert          = "mesh.cert.v1"
    SchemaError         = "mesh.error.v1"
    SchemaInventory     = "mesh.inventory.v1"
)

type EnrollRequest struct {
    Schema      string     `json:"schema"`
    NodeID      string     `json:"node_id"`
    CSRPEM      string     `json:"csr_pem"`
    Profile     string     `json:"profile,omitempty"`
    ServiceName string     `json:"service_name,omitempty"`
    Roles       []string   `json:"roles,omitempty"`
    Client      ClientInfo `json:"client,omitempty"`
}

type ClientInfo struct {
    Version string `json:"version"`
    OS      string `json:"os"`
    Arch    string `json:"arch"`
}

type EnrollStatus struct {
    Schema    string     `json:"schema"`
    RequestID string     `json:"request_id"`
    Status    string     `json:"status"` // pending|approved|denied|expired
    Cert      *CertBundle `json:"cert,omitempty"`
    Reason    string     `json:"reason,omitempty"`
}

type CertBundle struct {
    Schema            string    `json:"schema"`
    CertID            string    `json:"cert_id"`
    Serial            string    `json:"serial"`
    Profile           string    `json:"profile"`
    Subject           string    `json:"subject"`
    NodeID            string    `json:"node_id"`
    Roles             []string  `json:"roles"`
    CertPEM           string    `json:"cert_pem"`
    ChainPEM          string    `json:"chain_pem"`
    TrustBundlePEM    string    `json:"trust_bundle_pem"`
    NotBefore         time.Time `json:"not_before"`
    NotAfter          time.Time `json:"not_after"`
    FingerprintSHA256 string    `json:"fingerprint_sha256"`
}

type RenewRequest struct {
    Schema  string `json:"schema"`
    CSRPEM  string `json:"csr_pem"`
    Profile string `json:"profile,omitempty"`
}

type RevokeRequest struct {
    Serial string `json:"serial,omitempty"`
    NodeID string `json:"node_id,omitempty"`
    Reason int    `json:"reason"`
    Note   string `json:"note,omitempty"`
}

type Error struct {
    Schema    string `json:"schema"`
    Code      string `json:"code"`
    Message   string `json:"message"`
    RequestID string `json:"request_id,omitempty"`
}
```

### 10.2 `internal/identity`

```go
package identity

type NodeID string

// ParseNodeID accepts "node-<base32>" (canonical, lowercase) or 64-char hex.
// It returns the canonical "node-<base32>" form.
func ParseNodeID(s string) (NodeID, error)
func (n NodeID) String() string

type Attestation struct {
    NodeID       NodeID
    PublicKeyHex string
    Source       string // "nexus-cli" | "static" | "manual"
    ObservedAt   time.Time
}

// Source resolves NodeId → currently known public key. It never signs and
// never reads the Nexus private key in v1.
type Source interface {
    Local(ctx context.Context) (Attestation, error)
    Resolve(ctx context.Context, id NodeID) (Attestation, error)
}

// Attestor is reserved for future Nexus PoP support.
type Attestor interface {
    Prove(ctx context.Context, id NodeID, challenge []byte) ([]byte, error)
}

type NexusCLI struct {
    Bin     string        // default "nexus"
    Timeout time.Duration // default 3s
}
func (n *NexusCLI) Local(ctx context.Context) (Attestation, error)
func (n *NexusCLI) Resolve(ctx context.Context, id NodeID) (Attestation, error)
```

`NexusCLI` 解析 `nexus node id --json` / `nexus node list --json`；**参数固定、不经 shell**，输出大小限制 1MiB，超时 3s。NodeId 与公钥的对应关系以输出为准（不自行用 base32 反推，因为 rotate-key 后二者可能不一致）。`Resolve` 的 `PublicKeyHex` 允许为空：`node list` 不一定返回公钥，批准主要依赖“节点是否存在 + NodeId 是否匹配”，而不是远端公钥。

### 10.3 `internal/ca` 与 `internal/cryptox`

```go
package ca

type KeyAlg string

const (
    KeyEd25519  KeyAlg = "ed25519"
    KeyECDSAP256 KeyAlg = "ecdsa-p256"
    KeyECDSAP384 KeyAlg = "ecdsa-p384"
)

type Profile struct {
    Name              string
    KeyAlg            KeyAlg
    TTL               time.Duration
    RenewAfter        time.Duration // 默认 TTL*2/3
    AllowRenewAfterExpiry time.Duration
    ClientAuth        bool
    ServerAuth        bool
    MaxRoles          int
}

type IssueInput struct {
    DeviceID    string
    NodeID      identity.NodeID
    CSR         *x509.CertificateRequest
    Profile     Profile
    ServiceName string
    Roles       []string
    Now         time.Time
}

type Issued struct {
    Cert        *x509.Certificate
    Chain       []*x509.Certificate
    CertPEM     []byte
    ChainPEM    []byte
    Serial      string
    Fingerprint string
}

type Authority interface {
    Issue(ctx context.Context, in IssueInput) (Issued, error)
    Revoke(ctx context.Context, serial string, reason RevocationReason, actor, note string) error
    CRL(ctx context.Context, issuerID string, now time.Time) (CRL, error)
    OCSP(ctx context.Context, reqDER []byte) ([]byte, error)
}

type RevocationReason int // RFC 5280: 0,1,2,3,4,5,6,8,9,10

type CRL struct {
    Number    int64
    ThisUpdate time.Time
    NextUpdate time.Time
    EntryCount int
    PEM       []byte
    DER       []byte
    SHA256    string
}

// Signer 由 cryptox 的 keySigner 包装 *ecdsa.PrivateKey / ed25519.PrivateKey
// 后满足；HSM 适配器实现同一接口（含 KeyID）。
type Signer interface {
    crypto.Signer
    KeyID() string
}
```

`cryptox`：

```go
package cryptox

type MasterKey struct {
    ID  string
    Key [32]byte
}

func LoadMasterKey(path, envVar string) (MasterKey, error)
func Encrypt(key MasterKey, purpose string, plaintext []byte) ([]byte, error) // AES-256-GCM, AAD=purpose
func Decrypt(key MasterKey, purpose string, envelope []byte) ([]byte, error)
func SealWithPassphrase(passphrase, plaintext []byte) ([]byte, error)         // Argon2id + AES-256-GCM
func OpenWithPassphrase(passphrase, envelope []byte) ([]byte, error)
func ParsePrivateKeyPEM(pem []byte) (crypto.Signer, error)
func MarshalPrivateKeyPKCS8(key crypto.Signer) ([]byte, error)
```

信封格式：`CM1.<key-id>.<base64url(nonce)>.<base64url(ciphertext)>`；AAD 绑定 `purpose`（如 `ca/intermediate`、`ocsp/responder`），防止跨用途重放。

### 10.4 `internal/enroll`

```go
package enroll

type Service interface {
    Request(ctx context.Context, req CreateRequest) (CreateResult, error)
    Status(ctx context.Context, id, secret string) (Status, error)
    Approve(ctx context.Context, id, actor string, roles []string) (ca.Issued, error)
    Deny(ctx context.Context, id, actor, reason string) error
}

type CreateRequest struct {
    NodeID      identity.NodeID
    CSR         *x509.CertificateRequest
    CSRPEM      []byte // 原始 PEM，用于哈希
    Profile     string
    ServiceName string
    Roles       []string
    Token       string
    Remote      string
}

type CreateResult struct {
    RequestID string
    Secret    string
    ExpiresAt time.Time
}

type Status struct {
    State  string
    Cert   *ca.Issued
    Reason string
}
```

事务：消费 token → 校验绑定（node/pubkey）→ 插入 pending → 审计；批准：锁请求 → 校验状态/CSR 哈希/NodeID → 调用 `ca.Issue` → 写 cert 文件 → DB 事务（cert + device active + request approved + audit）。

### 10.5 `internal/store`

```go
package store

type Store interface {
    // enrollment
    CreateEnrollRequest(ctx context.Context, r model.EnrollRequest) (model.EnrollRequest, error)
    GetEnrollRequest(ctx context.Context, id string) (model.EnrollRequest, error)
    ApproveEnrollRequest(ctx context.Context, id string, cert model.Cert, actor string) error
    DenyEnrollRequest(ctx context.Context, id, actor, reason string) error
    ExpirePendingEnrollRequests(ctx context.Context, before time.Time) (int, error)
    MarkCertSuperseded(ctx context.Context, oldSerial, newSerial string) error

    // devices
    UpsertDevice(ctx context.Context, d model.Device) error
    GetDeviceByNodeID(ctx context.Context, nodeID string) (model.Device, error)
    SetDeviceStatus(ctx context.Context, id, status string, at time.Time) error

    // certs
    InsertCert(ctx context.Context, c model.Cert) error
    GetCertBySerial(ctx context.Context, serial string) (model.Cert, error)
    ActiveCert(ctx context.Context, deviceID, profile string) (model.Cert, error)
    ListCerts(ctx context.Context, f model.CertFilter) ([]model.Cert, error)
    MarkCertRevoked(ctx context.Context, serial string, at time.Time) error

    // revocations / crl
    InsertRevocation(ctx context.Context, r model.Revocation) error
    ListRevocations(ctx context.Context, issuerID string, includeExpired bool) ([]model.Revocation, error)
    NextCRLNumber(ctx context.Context, issuerID string) (int64, error)
    RecordCRL(ctx context.Context, p model.CRLPublication) error
    LatestCRL(ctx context.Context, issuerID string) (model.CRLPublication, error)

    // trust
    InsertTrustBundle(ctx context.Context, t model.TrustBundle) error
    ActiveTrustBundle(ctx context.Context) (model.TrustBundle, error)

    // audit
    AppendAudit(ctx context.Context, a model.AuditEntry) error

    Close() error
}
```

SQLite 实现：`db.SetMaxOpenConns(1)`（写者单连接）+ 读连接池可另开（WAL 允许并发读）；`busy_timeout` + 重试 3 次；所有时间参数用 UTC。

### 10.6 `internal/meshnet`

```go
package meshnet

type RevocationMode string

const (
    RevocationNone   RevocationMode = "none"
    RevocationCRL    RevocationMode = "crl"
    RevocationOCSP   RevocationMode = "ocsp"
    RevocationEither RevocationMode = "either"
)

type Config struct {
    CertFile    string
    KeyFile     string
    CertPEM     []byte
    KeyPEM      []byte
    TrustBundle string
    TrustPEM    []byte
    ServerName  string
    RootPinSHA256 string
    Revocation  RevocationMode
    CRLURL      string
    OCSPURL     string
    Strict      bool
    Policy      Policy
    Now         func() time.Time
}

type Policy struct {
    AllowRoles  []string
    AllowNodes  []string
    AllowService string
    RequireClientCert bool
}

type Peer struct {
    NodeID   string
    Roles    []string
    Service  string
    Profile  string
    Serial   string
    NotAfter time.Time
}

func ServerTLS(cfg Config) (*tls.Config, error)
func ClientTLS(cfg Config) (*tls.Config, error)
func PeerFromContext(ctx context.Context) (Peer, bool)
func (p Policy) Authorize(peer Peer) error

type RevocationChecker interface {
    Check(ctx context.Context, cert *x509.Certificate) error
}
```

错误哨兵：

```go
var (
    ErrUntrustedChain       = errors.New("meshnet: untrusted chain")
    ErrNodeIDMismatch      = errors.New("meshnet: node id mismatch")
    ErrRevoked             = errors.New("meshnet: certificate revoked")
    ErrRevocationUnavailable = errors.New("meshnet: revocation data unavailable")
    ErrPolicyDenied        = errors.New("meshnet: policy denied")
)
```

### 10.7 `internal/agent`

```go
package agent

type Config struct {
    ServerURL   string
    JoinToken   string
    DataDir     string
    Profile     string
    Roles       []string
    NodeID      string // 可覆盖；默认从 nexus CLI 读取
    NexusBin    string
    RenewCheck  time.Duration
    RootPinSHA256 string
}

type Agent struct{ /* ... */ }

func New(cfg Config) (*Agent, error)
func (a *Agent) Enroll(ctx context.Context) error
func (a *Agent) Run(ctx context.Context) error
func (a *Agent) Status(ctx context.Context) (Status, error)
func (a *Agent) RotateKey(ctx context.Context) error
```

`Status` 含 `state, node_id, cert_id, serial, not_after, last_error, trust_version`；`doctor` 复用并追加检查项。

---

## 11. 测试策略

### 11.1 分层

| 层 | 范围 | 工具 | 是否进 CI |
|---|---|---|---|
| 单元 | 解析、profile、策略、CRL/OCSP 编解码、token、时钟边界 | `testing` 表驱动 | ✅ 全平台 |
| 组件 | store + ca + 文件布局（临时目录） | `testing` + `t.TempDir()` | ✅ Linux（Windows 也跑） |
| 集成 | 真实 TLS 握手、注册/批准/续期/吊销全流程 | `net/http/httptest` + 真实证书 | ✅ Linux |
| e2e | mesh-ca + mesh-agent 双进程、进程重启、断网 | shell/Go `os/exec` | ✅ Linux |
| 跨平台 | windows 原生测试；android 交叉编译 + 测试编译 | GitHub Actions | ✅ |
| 手工 | Termux 真机冒烟、Windows 服务安装 | 文档脚本 | 发布前 |

### 11.2 单元用例（关键）

| 模块 | 用例 |
|---|---|
| identity | `node-<base32>` 解析/规范化；hex 输入；大小写；长度错误；`node-` 前缀缺失；base32 非法字符；rotate-key 后 NodeId 与当前公钥不一致时仍以存储的 NodeId 为准 |
| ca/profile | 证书 SAN 精确集合；CN=NodeId；角色数量上限；admin 无 serverAuth；TTL 边界；中间 CA 到期截断 |
| csr | 签名错误；多 PEM 块；RSA 公钥被拒；CSR 自带 SAN 被忽略；CN 与请求不一致 |
| token | 单次消费；过期；绑定 node 不匹配；绑定 pubkey 不匹配；并发消费只成功一次 |
| revocation | CRL 编号单调；重复吊销幂等；过期条目裁剪；CRL 签名/nextUpdate；回滚检测 |
| ocsp | good/revoked/unknown；不支持 hash → malformed；响应签名可验；nextUpdate |
| meshnet | 角色/NodeId 匹配；未知角色拒绝；过期证书拒绝；宽限期仅 renew；TLS1.2 在 Ed25519 下拒绝；CRL 软失败窗口 |
| 文件 | 原子写崩溃模拟（临时文件残留）；权限 0600；Windows rename 失败回滚 |
| 清单 | 无敏感字段；吊销状态映射；版本单调 |

### 11.3 集成场景

1. **注册全流程**：初始化根/中间（测试内生成）→ 创建 token → 请求 → 未批准不能领证 → 批准 → agent 落盘 → mTLS 握手成功。
2. **续期**：推进假时钟到 2/3 → 续期 → 新旧证书都可握手（重叠期）→ 旧证书过期后仅新证书可用。
3. **吊销**：吊销 → CRL 立即更新 → 新连接握手失败（`ErrRevoked`）；旧连接不被强制断开（文档化）。
4. **宽限期**：证书过期 1 天 → 仅 `/v1/renew` 可用；过期 8 天 → 拒绝，需重新注册。
5. **中间 CA 轮换**：新 bundle 发布 → 新证书链到新中间 → 旧中间仍在 bundle 内可验旧证书。
6. **服务端重启**：签发中断 → 重启 → 无重复 serial、无丢失 active 证书。
7. **DB 锁/磁盘失败注入**：返回 503，不产生部分文件。
8. **certwarden 清单**：生成 inventory → 校验 JSON schema、无敏感字段、吊销 2 分钟内可见（缩短周期测试）。

### 11.4 安全与负向测试

- 冒用：拿别人 NodeId + 自己的 CSR → 未批准不能签发；批准后证书 CN/SAN 仍为别人 NodeId 时应拒绝（测试服务端强校验）。
- token 重放/并发：N 个并发请求只一个成功。
- 证书混淆：用另一套根签的证书握手 → `ErrUntrustedChain`。
- 角色提升：CSR/请求里写 `admin` 但批准只给 `device` → 证书无 admin 角色。
- 路径穿越：cert_id/serial 作为文件名前必须 `^[a-f0-9-]+$` 校验。
- 时钟回拨：CRL 旧版本、证书 NotBefore 未来 → 拒绝并告警。
- 拒绝服务：超大 CSR（>64KiB）、超多 SAN/角色、超长 NodeId → 400 且限流。
- 日志泄露：断言日志中不出现 `PRIVATE KEY`、token 明文、完整 CSR。

### 11.5 三平台 CI 矩阵

```yaml
name: ci

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  linux:
    name: linux/amd64 (full)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.25.5"
          cache: true
      - name: gofmt
        run: test -z "$(gofmt -l .)"
      - name: Build
        run: go build ./...
      - name: Vet
        run: go vet ./...
      - name: Test (race)
        run: go test -race -count=1 ./...
      - name: Cross-build windows/amd64
        env: { GOOS: windows, GOARCH: amd64, CGO_ENABLED: "0" }
        run: go build ./...
      - name: Cross-build android/arm64
        env: { GOOS: android, GOARCH: arm64, CGO_ENABLED: "0" }
        run: go build ./cmd/mesh-agent

  windows:
    name: windows/amd64 (native)
    runs-on: windows-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.25.5"
          cache: true
      - name: Build
        run: go build ./...
      - name: Vet
        run: go vet ./...
      - name: Test (agent/meshnet/identity/cryptox/platform/protocol)
        run: go test -count=1 ./cmd/mesh-agent/... ./internal/agent/... ./internal/meshnet/... ./internal/identity/... ./internal/cryptox/... ./internal/platform/... ./pkg/...

  android:
    name: android/arm64 (cross)
    runs-on: ubuntu-latest
    env:
      GOOS: android
      GOARCH: arm64
      CGO_ENABLED: "0"
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.25.5"
          cache: true
      - name: Build agent
        run: go build -o /tmp/mesh-agent-android-arm64 ./cmd/mesh-agent
      - name: Compile all test packages
        run: go list ./... | xargs -n1 go test -c -o /dev/null
```

说明：

- **server 只交付 Linux**，但 `store/ca` 是纯 Go，Windows 上可编译/跑单测；Windows job 只跑与 agent 相关的包，避免 SQLite/文件语义差异造成假失败。
- Android 无法在 glibc 主机执行测试二进制，因此 CI 做“全部测试包编译”；运行时验收在 Termux 真机按 `docs/PLATFORMS.md` §4 执行（W-02 产出脚本）。
- 可选加 `staticcheck`，但不作为 v1 门禁（避免版本噪音）。
- `go test -race` 只在 Linux；Windows/Android 不要求 race（交叉/原生限制）。

### 11.6 验收门槛

- `go build ./... && go vet ./... && go test -race -count=1 ./...` 全绿。
- Windows 原生测试包全绿；Android 交叉构建 + 测试编译全绿。
- `mesh-ca` 在空目录一条命令初始化（测试根）并可完成注册→签发→mTLS→吊销→拒绝 全流程。
- `mesh-agent doctor` 在 linux/windows（Termux 手工）均返回 0。
- 文档：`docs/DESIGN.md`（本文）、`docs/PLATFORMS.md`（W-02）、`docs/QUICKSTART.md`（W-15）。

---

## 12. 工作包拆分

| 工作包 | 交付 | 依赖 | 验收 |
|---|---|---|---|
| **W-02 骨架** | 包布局、`pkg/protocol` 类型、config、platform 原子写、CI 矩阵、`PLATFORMS.md`、空实现 + `go build/vet/test` 绿 | W-01 | 三平台 CI 通过；无业务逻辑 |
| **W-10 私有 CA** | 根/中间初始化、离线签名、`ca.Issue/Revoke/CRL/OCSP`、SQLite schema/migrations、文件布局、单元/组件测试 | W-02 | 测试根可签发；CRL/OCSP 可解析；重启不丢数据 |
| **W-11 设备注册** | join token、请求/批准/拒绝、request secret、Nexus CLI 适配、`mesh-agent enroll`、限流/审计 | W-10 | 两段式注册全流程；token 重放/冒用测试通过 |
| **W-12 轮换与吊销自动化** | 续期循环、宽限期、幂等、CRL 事件触发、吊销传播、指标/告警、备份脚本 | W-11 | 续期/吊销/宽限期集成测试；CRL ≤10min |
| **W-13 服务 mTLS** | `meshnet` TLS 工厂/Peer/Policy/吊销检查、热加载、agent-runtime/api 示例、接入文档 | W-10 | 真实握手 + 吊销拒绝；示例可运行 |
| **W-14 certwarden 联动** | `mesh.inventory.v1` 导出、文件/HTTP 发布、certwarden 看板读取适配 | W-10 | 统一视图可见；吊销 2min 内同步 |
| **W-15 e2e** | 双进程 e2e、重启/断网/磁盘失败、Termux/Windows 冒烟、QUICKSTART | W-12/W-13/W-14 | 全流程脚本绿；文档可照做 |

拆分原则：W-10 不依赖 agent；W-13 只依赖 W-10 的证书与 trust bundle；W-14 只读；W-15 收口。

---

## 13. 风险与开放问题

| 风险 | 影响 | 缓解 |
|---|---|---|
| Nexus 无签名 IPC，注册无法做 PoP | token 泄露 + NodeId 公开 → 可能被冒名（有管理员批准兜底） | 默认人工批准；token 绑定公钥；预留 `Attestor`；推动 Nexus 增加 `node sign`（截至 2026-12-13 核对无此能力） |
| NodeId 与公钥解耦（rotate-key） | 误用 base32 反推导致身份错配 | 以 `nexus node id --json` 的 `node_id` 为准；换钥必须重新批准；测试覆盖 |
| TLS 1.3-only 与旧服务不兼容 | 老客户端握手失败 | 提供 `service-ecdsa-p256` + TLS1.2 profile；默认仍 TLS1.3 |
| CRL 体积增长 | 下载慢/内存占用 | v1 上限 10 万条；过期裁剪；监控 `crl_age/size`；必要时演进 delta（不在 v1） |
| 吊销检查依赖网络 | 断网时无法判断吊销 | 软失败窗口 + 本地缓存；关键服务 strict；断网时长告警 |
| Android 信任库/文件权限差异 | agent 无法安装或读取 | 只写应用私有 PEM；不碰系统库；Termux 路径回退；真机冒烟 |
| 根密钥丢失/泄露 | 全网身份灾难 | 两份离线加密备份、异地保管；半年恢复演练；根泄露重建流程文档化 |
| SQLite 单写者 | 高并发签发排队 | 写连接串行 + busy_timeout；签发量级（万级设备/天）足够；指标监控 |
| 时钟漂移 | 证书未生效/CRL 误判 | 5 分钟回拨；启动自检；doctor 报偏差 |
| certwarden 联动耦合过深 | 两边发布互相阻塞 | 只读清单、文件优先、失败降级；不共享 DB/密钥 |

开放问题（不阻塞 W-02，需在 W-11/W-13 前定）：

1. Nexus 是否计划提供 `nexus node sign` 或外部证书加载？若提供，注册可升级为 PoP、mTLS 可直接复用 Nexus 传输。
2. Android 上业务 App 如何消费 PEM（App 内 `tls.Config` / 企业 MDM）？W-13 给两种示例。
3. 生产 trust domain 与 DNS 命名（`mesh.internal` 还是 `<net>.nexus`）由协调者定；本文用可配置项。
4. 是否需要为服务证书提供“多实例同一身份”（同一服务多副本共享证书）？v1 默认每实例一张，W-13 评估。
5. CRL/OCSP 的公网可达性：若设备只能走 Nexus 覆盖网，需确认 `mesh-ca` 的覆盖网域名与端口。

---

## 附录 A：`meshctl` CLI 草案

```text
meshctl ca init-root       --out ./root --passphrase-file ./pass
meshctl ca init-intermediate --root ./root --out ./int --passphrase-file ./pass
meshctl ca sign-intermediate --root ./root --csr ./int/int.csr --out ./int/int.crt.pem
meshctl ca show            --data-dir /var/lib/certmesh
meshctl ca rotate-ocsp     --data-dir /var/lib/certmesh

meshctl token create       --node-id node-... --ttl 15m [--pubkey <hex>] [--roles api]
meshctl enroll list        [--status pending] [--json]
meshctl enroll approve     <request-id> [--roles api] [--profile service] [--service-name api.mesh.internal]
meshctl enroll deny        <request-id> --reason "..."

meshctl admin issue        --csr ./admin.csr --node-id node-... --name alice --out ./admin.crt.pem
meshctl keygen             --out ./admin.key --alg ed25519
meshctl device list        [--status active] [--json]
meshctl device revoke      --node-id node-... --reason keyCompromise
meshctl cert list          [--node-id ...] [--profile ...] [--json]
meshctl cert revoke        --serial <hex> --reason cessationOfOperation
meshctl cert show          --serial <hex> [--json]

meshctl crl publish        [--issuer int-1]
meshctl crl show           [--issuer int-1]
meshctl trust show         [--json]
meshctl trust rotate       --add ./new-int.crt.pem

meshctl inventory export   --out ./publish/inventory.json
meshctl backup create      --out ./backup.tar.gz
meshctl backup verify      --in ./backup.tar.gz
meshctl doctor             [--json]
```

约定：默认连 `/run/certmesh/mesh-ca.sock`；`--remote` 时用 mTLS（`--cert/--key/--trust`）；所有写命令必须 `--yes` 或交互确认；`--json` 输出稳定 schema。

## 附录 B：`mesh-agent` 配置示例

```yaml
server_url: "https://mesh-ca.mesh.internal:8443"
data_dir: "/var/lib/certmesh-agent"
profile: "device"
roles: ["agent-runtime"]
nexus_bin: "nexus"
renew_check: 15m
http_timeout: 30s
trust_root_pin: "sha256:<hex>"   # 带外固定的根证书指纹

install:
  cert_path: "/var/lib/certmesh-agent/certs/current/cert.pem"
  key_path:  "/var/lib/certmesh-agent/certs/current/key.pem"
  chain_path: "/var/lib/certmesh-agent/certs/current/chain.pem"
  trust_path: "/var/lib/certmesh-agent/certs/current/trust.pem"

reload:
  enabled: false
  argv: ["systemctl", "reload", "my-service"]
  timeout: 30s

tls:
  server_name: "mesh-ca.mesh.internal"
  min_version: "1.3"
```

## 附录 C：参考资料

- Nexus 身份与传输：`/home/appen/Nexus/crates/nexus-core/src/identity.rs`、`crates/nexus-network/src/keystore.rs`、`crates/nexus-network/src/tls.rs`、`docs/USER_MANUAL.md` §5.1–5.4。
- Nexus CLI JSON：`crates/nexus-cli/src/main.rs`（`node id --json` 输出 `node_id` + `public_key_hex`）。
- certwarden 设计参考：`/home/appen/repos/certwarden/docs/DESIGN.md`（存储/加密/跨平台/测试结构）、`docs/PLATFORMS.md`、`internal/cryptox`、`internal/platform`。
- RFC 5280（X.509/CRL）、RFC 6960（OCSP）、RFC 8410（Ed25519 in X.509）、RFC 8446（TLS 1.3）。
- Go 文档：`crypto/x509`（`CreateCertificate`、`CreateRevocationList`、`ParseRevocationList`）、`crypto/tls`（`VerifyConnection`）、`golang.org/x/crypto/ocsp`、`modernc.org/sqlite`。

## 变更记录

| 日期 | 版本 | 变更 |
|---|---|---|
| 2026-12-13 | v0.1 | W-01 初稿：完成架构/profile/注册/吊销/存储/接口/测试/CI 与 D1–D3 复核 |
