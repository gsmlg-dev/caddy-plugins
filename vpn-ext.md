# Caddy VPN 扩展开发说明

本文供 Codex 分阶段实现和验收。目标是让应用在 VPN 断开时收到可靠的本地通知，让客户端从现有 DHCP 服务器获取配置，并让选定的局域网服务能跨 VPN 被发现。

**状态**　配置与运行方法见[服务端指南](vpn/README.md#optional-ip-session-extensions)和[客户端指南](vpn/CLIENTS.md#ip-sessions-dynamic-addresses-and-discovery)。提供[完整 Caddyfile](vpn/examples/extensions.Caddyfile)、[客户端 JSON](vpn/examples/client-extensions.json) 和[隔离网络测试入口](vpn/README.md#isolated-extension-checks)。

## 一、交付顺序与边界

| 顺序 | 交付内容 | 核心验收 |
|---|---|---|
| 1 | IP 会话事件 `on_connect`、`on_disconnect` | 断网、会话替换和正常停止均可通知，重复清理不会重复通知 |
| 2 | 对接外部 DHCPv4 服务器 | 身份认证后取得、续租和撤销租约，静态地址仍可用 |
| 3 | 双向 mDNS 反射和 DNS-SD 服务过滤 | 两侧能发现允许的服务，记录不会泄漏给其他客户端或循环转发 |

三项能力独立启用，默认关闭。每项都要覆盖 Caddy 服务端、适用的 Go 客户端路径和独立 Rust 客户端。保留原生 QUIC、HTTP/3 和 HTTP/2 回退，保持现有 TCP/UDP 代理与同端口网站兼容。

### 已有能力须保留

- Caddy 按服务生命周期管理每个 `ip` 身份的 TUN。启动时创建，客户端断开、重连或切换传输时复用，最后一个活跃配置停止时释放。配置校验、失败回滚和无关 reload 不得遗留或重复创建设备。
- 例如网关 `vpn0` 使用 `10.100.24.1/24`，客户端使用 `10.100.24.17/24`。静态身份的 `addresses` 只授权 `10.100.24.17/32`。Linux 自动生成直连路由，无须重复添加 `10.100.24.0/24`。
- `device.routes` 安装在服务端，身份的 `routes`、`dns` 下发给客户端。客户端本地 `tun.addresses`、`tun.routes`、`tun.dns` 分项优先，未指定的项才取会话配置。自动配置由 `configure` 控制。路由可达性、目的 ACL、主机转发和回程路由须分别验证。
- 保留证书校验、源地址归属、`allowed_cidrs`、`allowed_ports`、反向流校验和 `allow_ping_from` 的边界。不得为新功能开放任意入站 IP、UDP 端口或组播网段。

首版不实现内置 DHCP 服务器、自管地址池、DHCPv6、二层 TAP 桥接、通用组播路由或 `pre_start` / `post_start` 脚本。多客户端共享单张 TUN 可单独评估，不作为这三项能力的前置条件。

## 二、连接与断开事件

**主要使用场景**　本地进程需要在 VPN 掉线时更新状态或收到信号。即使 TUN 仍然存在，也必须能观察到会话断开。

服务端建议在 `server <name>` 内的 `identity` 上配置。以下片段使用现有静态地址。

```caddyfile
identity laptop {
    token {env.VPN_LAPTOP_TOKEN}
    modes ip
    allowed_cidrs 10.100.24.1/32
    addresses 10.100.24.17/32
    device {
        name vpn0
        addresses 10.100.24.1/24
        configure
    }
    on_connect /etc/caddy/vpn/connected.sh
    on_disconnect /etc/caddy/vpn/disconnected.sh
}
```

客户端建议在指定 outbound 上配置，Go 与 Rust 采用相同 JSON。两端各自运行本地配置的脚本，互不传递脚本路径或命令。

```json
{
  "outbounds": {
    "gateway": {
      "address": "vpn.example.com:443",
      "server_name": "vpn.example.com",
      "token_env": "CADDY_VPN_TOKEN",
      "on_connect": "/etc/vpn/connected.sh",
      "on_disconnect": "/etc/vpn/disconnected.sh"
    }
  },
  "default_outbound": "gateway",
  "tun": {
    "name": "vpn0",
    "addresses": ["10.100.24.17/24"],
    "configure": true
  }
}
```

### 事件契约

| 场景 | 行为 |
|---|---|
| 服务启动、仅创建 TUN、握手失败、认证拒绝、地址配置失败 | 不发连接事件，不为失败尝试补发断开事件 |
| IP 会话成功 | 服务端在授权、地址绑定、后端挂接和成功应答写出后触发。客户端在收到有效配置、完成所需接口配置并可收发后触发 |
| TCP / UDP 代理请求、健康检查、配置校验 | 不触发。客户端单次 CLI 探测不运行本机脚本 |
| QUIC 路径迁移、同一会话续租、无关 reload | 会话未变时不重复触发 |
| 主动关闭、传输失败、超时、策略撤销、租约失效、服务停止 | 本端确认会话失效时触发一次断开，停止转发并释放会话资源。无需等待 TUN 删除 |
| 同一身份接管或断线重连 | 旧会话先断开，新会话就绪后再连接。旧连接迟到的清理不得影响新会话 |

按本端、身份或 outbound 和 `session_id` 去重。每个成功会话在进程正常运行期间各派发一次连接和断开事件。链路静默中断以传输层确认超时为准，记录检测耗时。进程崩溃、强制终止或断电无法保证脚本送达，脚本应按会话 ID 幂等处理。

### 脚本接口

| 环境变量 | 含义 |
|---|---|
| `VPN_EVENT`、`VPN_ROLE` | `connect` / `disconnect`，`server` / `client` |
| `VPN_SESSION_ID`、`VPN_INTERFACE` | 实际会话 ID、实际 TUN 名称 |
| `VPN_CLIENT_ID`、`VPN_OUTBOUND` | 服务端认证身份名、客户端本地节点名。仅提供本端已知值 |
| `VPN_CLIENT_IP` | 已分配的客户端主地址，不带前缀。断开事件使用该会话最后的有效值 |
| `VPN_REMOTE_ADDR` | 本端观察到的传输对端地址和端口。经过四层代理时可能是代理地址 |
| `VPN_PROTOCOL` | 实际选中的 `quic`、`h3` 或 `h2` |
| `VPN_DISCONNECT_REASON` | 断开时使用稳定枚举，例如 `local_close`、`peer_close`、`timeout`、`transport_error`、`replaced`、`policy_revoked`、`lease_expired`、`shutdown`。无法区分时用 `unknown` |

只执行管理员配置的本地绝对路径，直接启动可执行文件。不得拼接 shell 命令、继承全部环境或传递令牌、密钥和认证头。脚本自行决定如何向本机应用发送信号。

按身份串行派发，跨身份限制并发。脚本不得占用数据转发循环或持有设备、会话锁。设置执行超时、输出上限和有界队列，记录失败、超时及队列饱和。饱和时对新会话施加背压，保留已连接会话的断开通知。脚本失败不阻止资源回收。正常停止时在有限时间内完成通知，并清理超时子进程。

## 三、外部 DHCPv4

由 VPN 服务端代表已认证的 IP 身份向现有 DHCP 服务器申请租约。外部服务器管理地址池、保留地址及租期。VPN 客户端继续通过隧道握手获取地址、路由和 DNS，无须在 TUN 上启动 DHCP 客户端。

建议将 `dhcp` 配置放在启用动态分配的身份内。下例假设外部 DHCP 服务器能向网关地址返回应答，并已为该 VPN 网段配置作用域。

```caddyfile
identity laptop {
    token {env.VPN_LAPTOP_TOKEN}
    modes ip
    allowed_cidrs 10.100.24.1/32 192.168.50.0/24
    routes 10.100.24.1/32 192.168.50.0/24
    dhcp {
        server 10.100.0.1
        relay_address 10.100.24.1
        subnet 10.100.24.0/24
    }
    device {
        name vpn0
        addresses 10.100.24.1/24
        configure
    }
}
```

### 实现要求

1. **先验证外部服务器的互通条件。** 使用 DHCPv4 标准报文和稳定的 Client Identifier。明确 UDP 端口、`giaddr`、返回路径、作用域选择及所需权限。支持外部服务器的中继场景时，使用真实可达的本机中继地址。禁止把客户端广播原样扩散到其他网段。参考 RFC 2131、2132、3046 和 3442。
2. **配置与身份。** 仅 `ip` 身份可以启用。建议首版静态 IPv4 与 DHCPv4 二选一，允许保留静态 IPv6。没有地址来源应在校验时失败。Client ID 应稳定区分 VPN 服务器和身份，跨重连、令牌轮换和进程重启保持稳定，不暴露令牌。
3. **获取和授权。** 认证成功后才发起申请。校验事务、Client ID、服务器标识、应答来源、租期及地址范围。拒绝网关、本机、网络地址、广播地址和已占用地址。收到有效 ACK 后原子登记该身份的单机 `/32`，再开放流量。收发两向都使用本次租约的地址归属。不得把整个 DHCP 作用域授权给单个客户端。
4. **配置下发。** 复用现有 `addresses`、`routes`、`dns` 与 HTTP Capsule 配置。动态客户端省略对应的静态 IPv4 地址。若显式配置与实际租约冲突，拒绝启用该会话并说明原因。路由和 DNS 按客户端显式配置、服务端身份配置、获准的 DHCP 选项依次取值。禁止由 DHCP 隐式替换默认路由、VPN 外层路径或系统 DNS。为动态地址安装所需的回程路由，并只清理本功能创建的资源。
5. **续租和断线。** 处理 T1 续租、T2 重绑定、NAK、到期、释放及重试退避。按身份串行管理租约，重连优先复用仍有效的绑定。接管时旧会话不得释放新会话的租约。最终释放或到期后清除地址映射、动态路由和旧流状态，保持服务端 TUN 存活。
6. **失败处理。** 没有有效租约时拒绝该 IP 会话，返回可识别的错误，不回退到直连或未授权地址。若续租改变地址或配置，首版可终止旧会话并重新握手。Go 和 Rust 必须在转发新流量前替换旧的动态配置，失败时撤销部分变更。测试首次启动和已存在 TUN 的重连两条路径。

现有模型按身份持有独立 TUN。多身份使用同一地址池时，需验证返回流量按租约 `/32` 到达正确设备，避免重复安装同一个直连前缀。无法保证隔离的拓扑应明确报错。不要假设给多张网卡配置同一网关地址即可工作。

## 四、mDNS 反射与 DNS-SD

目标是让两侧局域网在显式授权后发现服务，例如 `.local` 主机、SSH、网络打印机或 AirPlay。普通 `dns_listen` 指向单播上游，即使端口同为 5353，也不提供 mDNS 反射。

```text
客户端 LAN ⇄ 客户端反射器 ⇄ 已认证的 VPN IP 会话 ⇄ 服务端反射器 ⇄ 服务端 LAN
```

建议服务端配置在 `identity` 内，客户端配置在对应 outbound 内。接口名都指各自机器上的本地设备。首版每个关联显式指定一张 VPN 接口和一张 LAN 接口。

```caddyfile
mdns {
    interfaces vpn0 eth0
    ipv4
    ipv6
    services _ssh._tcp _ipp._tcp _airplay._tcp
}
```

在客户端的 outbound 对象中加入对应的 `mdns` 字段。

```json
{
  "mdns": {
    "interfaces": ["vpn0", "enp1s0"],
    "ipv4": true,
    "ipv6": true,
    "services": ["_ssh._tcp", "_ipp._tcp", "_airplay._tcp"]
  }
}
```

### 数据路径与限制

- 两端显式启用并完成能力协商后，才允许该身份反射。未启用或旧版对端继续使用普通 VPN。有效范围取两端允许的地址族、服务类型和身份授权的交集。默认不跨身份转发。
- LAN 侧仅处理 UDP 5353 的 IPv4 `224.0.0.251` 和 IPv6 `ff02::fb`，绑定指定接口并设置正确的 IPv6 scope。按 RFC 6762、6763 处理本链路来源、TTL / Hop Limit、查询、响应、公告和缓存失效。反射端在本地链路重新发包，使用 TTL / Hop Limit 255。
- TUN 是三层设备。当前服务端只接收目的属于该身份的回包，客户端还要求匹配反向流。建议为 mDNS 增加受会话约束的独立消息通道，明确帧类型、长度、版本协商和身份绑定。不要放宽通用 IP 收发校验，也不要要求 TUN 支持以太网广播。
- 在实现前将消息格式、兼容策略和失败行为写入 [协议规范](vpn/spec/PROTOCOL.md)。覆盖原生 QUIC、H3、H2，禁止未经协商复用现有上下文 ID。限制长度、队列和速率。超出传输上限时计数并丢弃，禁止截断成无效 DNS 报文。
- `services` 省略时，该端允许所选接口上的 mDNS 服务发现和独立 `.local` 主机名查询。显式空列表视为配置错误。任一端设有白名单时，按交集过滤，交集为空则不转发。
- 服务过滤须同时检查问题、回答、权威和附加记录。允许的 PTR 可关联相应实例的 SRV、TXT 和目标 A/AAAA，混合报文中的其他服务必须过滤。启用白名单后，只允许解析与获准服务关联的主机名，禁止通过额外查询或附加记录绕过限制。
- 处理请求单播回复的查询，限定应答目标、接口、来源会话和有效期。加入有界去重缓存、方向标记及速率限制，防止反射回环或放大。支持与 Avahi 等本地服务共存，端口冲突时输出可诊断错误。
- 会话断开时清除该会话的查询与转发状态。最后一个使用者退出时释放组播成员资格及套接字。无关 reload 不得重复加入组播或重复转发。

**发现不代表能访问。** 验收时要分开检查能否发现服务、能否解析目标、目标地址是否可路由、实际服务连接是否符合 ACL。链路本地 IPv6 地址不能直接跨网段访问，禁止自动开放目标端口或修改 NAT。

## 五、代码入口

| 工作项 | 建议先读 |
|---|---|
| Caddyfile、配置校验与重载 | [vpn/caddyfile.go](vpn/caddyfile.go)、[vpn/app.go](vpn/app.go)、[vpn/server/config.go](vpn/server/config.go) |
| 会话建立、接管和设备所有权 | [engine.go](vpn/server/engine.go)、[devices.go](vpn/server/devices.go)、[native.go](vpn/server/native.go)、[http.go](vpn/server/http.go) |
| Go 客户端初连与重连 | [client.go](vpn/client/client.go)、[tun.go](vpn/client/tun.go)、[transport.go](vpn/client/transport.go)、[Linux TUN](vpn/device/tun_linux.go) |
| Rust 客户端 | [config.rs](rust/vpn-client/src/config.rs)、[tun.rs](rust/vpn-client/src/tun.rs)、[transport](rust/vpn-client/src/transport/)、[Linux 后端](rust/vpn-client/src/platform/linux.rs) |
| 协议与互操作 | [Go 协议](vpn/protocol/)、[Rust 协议](rust/vpn-protocol/src/)、[共享测试数据](vpn/testdata/)、[集成测试](vpn/integration/) |

重点检查首次连接与重连是否使用相同的事件、地址及路由逻辑。DHCP 请求、脚本执行和组播 I/O 不能阻塞全局设备锁。沿用现有 Go/Rust 依赖与测试工具，新增依赖时说明原因。

## 六、验收清单

每个阶段先补测试，再实现。提交结果时分别标明内存模拟、真实协议互通和 Linux 内核网络测试的覆盖范围。

- [x] 旧配置原样可用。Caddyfile 适配后的 JSON 与直接 JSON 配置等价。错误字段组合在校验阶段失败，无设备、脚本、租约或组播副作用。
- [x] 用记录事件的测试脚本验证首连、主动断开、黑洞超时、快速接管、撤销权限、重载和停服的顺序与次数。覆盖脚本超时、异常退出、并发及凭据不泄漏。
- [x] 使用可控时钟和 DHCP 测试服务器覆盖申请、续租、重绑定、NAK、过期、重复地址、错误应答、重连换址及两个身份并发。再用隔离网络内的真实外部 DHCP 服务器验证租约与回程路由。
- [x] 在两个隔离 LAN 上发布允许和禁止的服务，双向验证 DNS-SD 浏览、解析、公告、撤销、单播响应、混合记录过滤、去重、速率限制和跨身份隔离。覆盖 IPv4、IPv6 和未启用扩展的旧对端。
- [x] 使用 Go 和 Rust 客户端分别强制 QUIC、H3、H2，验证每种传输的实际结果。阻断外层 UDP 验证 H2 回退。认证、证书或 ACL 失败均不得回退到 DIRECT。
- [x] Linux 实机或隔离网络命名空间中检查客户端断线后服务端 TUN 仍在，服务停止后相关接口、路由、套接字和进程均释放。原有直连路由、系统 DNS、普通网站及代理保持可用。
- [x] 更新 [服务端指南](vpn/README.md)、[客户端指南](vpn/CLIENTS.md)、示例和必要的协议测试数据，说明权限、兼容性、错误处理与停用方法。

### 本地验收记录（2026-12-15）

- **单元与内存测试通过。** Caddyfile 与 JSON 配置、脚本隔离与顺序、接管和撤销、可控时钟下的 T1/T2、NAK、延迟 ACK 和过期、地址冲突、DNS-SD 过滤、查询时效、去重和限速均有回归测试。
- **真实协议互通通过。** Caddy 与 Go、Rust 客户端分别验证 QUIC、H3、H2 及阻断 UDP 后的 H2 回退。另以真实 QUIC 连接模拟双向丢包，验证服务端超时只通知一次。共享端口网站、代理、认证和证书检查通过。
- **Linux 隔离网络通过。** dnsmasq 2.93 验证真实租约申请、续租和释放。使用 TUN 和两个独立 LAN 验证双身份回程路由、重连换址及换路由、端口 ACL、重载和资源清理。在客户端同时运行 Avahi 0.8 时，IPv4 和 IPv6 双向 DNS-SD、A/AAAA 记录、单播响应及撤销均通过。复现命令见[隔离网络测试](vpn/README.md#isolated-extension-checks)。
- **兼容性通过。** 从 `4333406` 构建的 Go 客户端通过 QUIC、H3 和 H2 接入新网关。未协商 `dhcp-options-v1` 时，网关仍下发租约地址和显式配置，省略 DHCP 提供的路由和 DNS。未协商 mDNS 时保持普通 IP 会话。
- **验证边界。** 在私有挂载和网络命名空间中，系统解析器在隧道建立前、运行中及关闭后均能通过原有直连路由查询独立的 dnsmasq。通过记录 `resolvectl` 调用检查显式 DNS 的配置与撤销及 DHCP DNS 的隔离，未接入宿主机的 systemd-resolved。T2、NAK 和租期耗尽由受控测试覆盖，重绑定只请求配置的服务器。

### 验证命令

从仓库根目录运行。涉及 DHCP、组播或路由变更的实网测试使用隔离网络，避免向现有局域网发送测试广播。H2 Extended CONNECT 需要 Caddy 启动时启用 `GODEBUG=http2xconnect=1`。

```sh
go test -mod=readonly -race ./vpn/...
go test -mod=readonly -race ./...
go vet -mod=readonly ./...
go mod tidy -diff
cargo fmt --manifest-path rust/Cargo.toml --all --check
cargo test --locked --manifest-path rust/Cargo.toml --workspace
cargo build --locked --manifest-path rust/Cargo.toml -p gsmlg-vpn-client
./scripts/check-builds.sh
VPN_CADDY_BINARY="$PWD/bin/caddy-vpn" \
VPN_RUST_CLIENT="$PWD/rust/target/debug/gsmlg-vpn" \
GODEBUG=http2xconnect=1 go test -mod=readonly -race -count=1 -v ./vpn/integration
```

上述命令覆盖现有检查。新增的 DHCP、脚本和 mDNS 场景应提供可重复运行的测试入口，并记录实际执行结果。没有运行的特权测试要明确标记为未验证。
