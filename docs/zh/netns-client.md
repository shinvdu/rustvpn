# 在网络命名空间中运行客户端守护进程

[English](../en/netns-client.md) | **中文** | [Русский](../ru/netns-client.md)

RustVPN 的客户端守护进程管理 TAP 设备、路由、DNS 以及（可选的）nftables。
这些在 Linux 上都是命名空间本地的，因此 `rustvpn-clientd` 可以在一个一次性的
网络命名空间中运行，而不触碰主机。这对 CI、sidecar/容器部署，以及在不危及主机
连通性的情况下测试 kill-switch 规则非常有用。

两个现有标志使这一切是安全的：

| 标志 | 用途 |
|---|---|
| `-socket PATH` | 使用显式 Unix socket，而不是 `/run/rustvpn-client/client.sock`。 |
| `-no-host-dns` | 不调用 `resolvectl`；DNS 由调用方在命名空间/容器内负责。 |

`-socket` 此前已支持；`-no-host-dns` 是新增的、默认关闭，因此主机的正常行为不变。

## 可复用的冒烟脚本

[`scripts/netns-client-smoke.sh`](../../scripts/netns-client-smoke.sh) 会创建一个
临时命名空间和一对 veth，用 `-no-host-dns` 启动守护进程，并对比前后主机的
`ip route`、`/etc/resolv.conf` 与接口列表。它绝不触碰 `govpn-server`、`tap10`、
`wg0` 或任何既有 NAT/防火墙规则。退出时（包括失败时）会清理全部内容。

```bash
# 仅隔离性冒烟（不需要 profile/服务器）
sudo ./scripts/netns-client-smoke.sh

# 使用一个 client profile，其服务器可从命名空间内的 192.0.2.1 访问
sudo -E RUSTVPN_PROFILE=/path/office.yaml \
     RUSTVPN_CLIENTD=target/debug/rustvpn-clientd \
     RUSTVPN_CLIENT=target/debug/rustvpn-client \
     ./scripts/netns-client-smoke.sh
```

当不是以 root 运行或 `ip` 不可用时，脚本以退出码 `77` 跳过。它不会静默回退到
主机网络。

## 手动步骤

```bash
ip netns add vpncli
ip link add veth0 type veth peer name veth1
ip link set veth1 netns vpncli
ip -n vpncli link set lo up
ip -n vpncli link set veth1 up
ip addr add 192.0.2.1/24 dev veth0 && ip link set veth0 up
ip -n vpncli addr add 192.0.2.2/24 dev veth1
ip -n vpncli route add default via 192.0.2.1

# 显式 socket，并把 DNS 交给调用方
ip netns exec vpncli rustvpn-clientd \
  -socket /tmp/rsvpn.sock -no-host-dns -idle-timeout 30 &
ip netns exec vpncli rustvpn-client status --json --socket /tmp/rsvpn.sock

# 从命名空间内部验证 TAP 与隧道
ip netns exec vpncli ip addr show rsvpn-gui
ip netns exec vpncli ping -c3 10.88.0.1

# 停止并清理
kill %1
ip netns del vpncli
ip link del veth0
```

## 命名空间中的 DNS

`-no-host-dns` 有意不触碰解析器。请用以下方式之一提供 DNS：

- 在命名空间内运行一个解析器（例如绑定到 veth 地址的 `dnsmasq`），并把它的地址
  写入命名空间的 `/etc/resolv.conf`；
- 直接把隧道的 DNS 服务器传给工作负载；或
- 在容器中通过 bind mount 注入 `/etc/resolv.conf`。

命名空间中的全隧道 profile 仍然要求在 profile 中提供 DNS 条目（校验逻辑不变）；
`-no-host-dns` 只是跳过主机侧的 `resolvectl` 调用。

## 命名空间内的 kill switch 与 MSS clamp

这两个特性都使用命名空间本地的 nftables 表，表名按守护进程实例限定（由 IPC
socket 路径的短哈希得出）：

- `inet rustvpn_killswitch_<hash>` —— 全隧道 kill switch，通过
  `kill_switch: true` 选择性启用；
- `inet rustvpn_mss_<hash>` —— 可选的 TCP MSS clamp。

由于网络命名空间拥有自己的 nftables 状态，测试与 CI 可以启用
`kill_switch: true` 并执行泄漏检查而不影响主机。**不要**在一次性的命名空间之外
在主机上运行 kill-switch 测试。按实例限定可防止同一命名空间中的两个 RustVPN
守护进程互相删除对方的表；可用以下命令列出它们：

```bash
ip netns exec vpncli nft list tables | grep rustvpn_
```

可以用以下方式验证全隧道命名空间 profile：

```bash
ip netns exec vpncli curl -s --max-time 5 https://example.invalid
# 预期请求走隧道，而不是主机的真实地址。
ip netns exec vpncli nft list tables | grep rustvpn_killswitch_
```

## 容器示例

```bash
docker run --rm \
  --cap-add=NET_ADMIN \
  --device=/dev/net/tun \
  -v /run/rustvpn-client:/run/rustvpn-client \
  rustvpn-clientd -socket /run/rustvpn-client/client.sock -no-host-dns
```

给容器它自己的网络命名空间；如果你希望只有容器内走路由，就让隧道接口成为唯一
出口。同样适用 `-socket` 与 `-no-host-dns` 两个标志；两个标志都不用时，主机的
默认行为不变。