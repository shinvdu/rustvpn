# Windows 安装、升级与签名

[English](../en/windows-install.md) | **中文** | [Русский](../ru/windows-install.md)

本手册涵盖 RustVPN Windows 客户端的 M5 按机器安装（per-machine）MSI。它不描述隧道/路由测试矩阵（M6）；相关内容见
[windows-client-status.md](../dev/windows-client-status.md) 和
[windows-client-research.md](../dev/windows-client-research.md)。

> 适用范围：Windows 10/11 x64、GUI + LocalSystem 守护进程 + Wintun。守护进程从不监听 TCP，MSI 也从不建立隧道。

---

## 1. 安装程序做了什么

MSI 为所有用户安装到 `Program Files\RustVPN`：

| 路径 | 用途 |
| --- | --- |
| `rustvpn-client-ui.exe` | Tauri GUI，以登录用户身份运行 |
| `rustvpn-clientd.exe` | 守护进程，注册为服务 `rustvpn-clientd` |
| `wintun.dll` | Wintun 0.14.1 amd64，按绝对路径加载 |
| `installer\setup-group.ps1` | 创建本地 `RustVPN` 组并添加安装账户 |
| `docs\` | GPL 文本、本手册、签名/版本元数据 |
| `licenses\` | Wintun 许可证、版本与 SHA-256 |

它还会创建：

- 服务 `rustvpn-clientd`：LocalSystem，**自动**启动（非延迟），独立进程，映像路径 `"...\rustvpn-clientd.exe" --service`；自动启动确保服务在交互式登录之前就拥有生产管道；
- 故障恢复：分别在 5 秒、10 秒和 30 秒后重启，一天后重置计数器；
- `RustVPN` 下的开始菜单快捷方式；
- 本地组 `RustVPN`，并将运行安装程序的账户加入其中；
- `HKLM\Software\RustVPN\Client`，包含语义版本和 MSI 版本。

不安装任何用户配置文件、配置目录、口令或钥匙串条目。配置文件保留在 `%LOCALAPPDATA%\RustVPN\profiles`；口令按用户保留在 Windows 凭据管理器中。

在 GUI 的“配置”页点“导入配置”，可以一次选择生成的 YAML 和同名 `.pass`：YAML 会复制到上述目录，口令直接存入 Windows 凭据管理器，下次连接无需再次输入。

桌面快捷方式**默认关闭**：

```powershell
msiexec /i RustVPN-<version>-x64.msi INSTALLDESKTOPSHORTCUT=1
```

### WebView2

GUI 需要 Microsoft Edge WebView2 Evergreen Runtime（Windows 11 通常自带；较旧的 Windows 10 可能没有）。MSI 会检查按机器或按用户的 EdgeUpdate 注册信息，若缺失则给出明确提示并停止。请先安装 Evergreen runtime：

<https://go.microsoft.com/fwlink/p/?LinkId=2124703>

这相当于 Tauri 的 `downloadBootstrapper` 设置；独立 MSI 在安装期间不会静默下载任何内容。

---

## 2. 安装

交互式（推荐首次安装）：

```powershell
msiexec /i .\RustVPN-0.2.0-x64.msi
```

静默安装，并显式添加部署账户（否则使用 `LogonUser`）：

```powershell
msiexec /i .\RustVPN-0.2.0-x64.msi /qn /l*v install.log `
    RUSTVPN_USER="$env:USERDOMAIN\$env:USERNAME"
```

安装需要提权（按机器）上下文，并会弹出 UAC 提示。`RUSTVPN_USER` 是公共属性；以 SYSTEM 身份安装的部署系统应始终设置它，因为 SYSTEM 本身无法成为有用的本地组成员。

安装之后：

```powershell
Get-Service rustvpn-clientd | Format-List Name,Status,StartType
Get-LocalGroupMember RustVPN
Get-FileHash 'C:\Program Files\RustVPN\wintun.dll' -Algorithm SHA256
```

预期的服务查询（`sc.exe qc rustvpn-clientd`）应包含：

```text
BINARY_PATH_NAME   : "C:\Program Files\RustVPN\rustvpn-clientd.exe" --service
SERVICE_START_NAME : LocalSystem
START_TYPE         : 2   AUTO_START
```

`sc.exe qfailure rustvpn-clientd` 会显示三个重启操作。服务启动后处于空闲状态；只有在某个配置文件连接之后，它才会创建 `wintun.dll` 适配器。

---

## 3. 服务账户、RustVPN 组与重新登录

守护进程以 LocalSystem 运行，因为创建 Wintun 适配器、安装路由/DNS/NRPT 以及 IPv6 防火墙规则都需要管理员权限。GUI 从不提权。

对本地命名管道 `\\.\pipe\rustvpn-clientd` 的访问仅限于：

- SYSTEM 和 Administrators；
- 本地 `RustVPN` 组（服务模式要求；若组缺失，服务会按 fail-closed 失败，而不会回退到 INTERACTIVE）；
- 控制台模式开发守护进程时，为守护进程自身的账户。

安装程序会创建 `RustVPN` 并添加执行安装的账户。组成员身份会被捕获到账户的登录令牌中，因此标准账户在能够使用管道之前必须**注销并重新登录**（或用一个全新的登录启动新进程）。在此之前，GUI/CLI 会报告拒绝访问。

添加另一个标准用户（需管理员操作）：

```powershell
net localgroup RustVPN <user> /add
# 该用户在之后必须注销/重新登录
```

如果安装程序无法添加该用户（例如域策略限制），辅助脚本会保留 `RustVPN` 组（必要时为空），以便 fail-closed 的服务仍能启动；此时手动添加账户并重新登录。如果组本身无法创建，服务启动会失败，安装会回滚。原因会记录到 `%TEMP%\RustVPN-setup-group.log`。

卸载时该组会**被保留**，连同其成员关系一起保留，因为管理员可能会独立于软件包管理它。如不再需要，请手动删除。

### 标准用户验证与进程 DACL

在发送口令之前，GUI 会解析管道服务器的 PID，并校验其映像路径/Authenticode 发布者。默认情况下，标准用户无法打开 LocalSystem 进程，因此守护进程在启动时会应用一个进程 DACL，向同一管道受众授予 `PROCESS_QUERY_LIMITED_INFORMATION | READ_CONTROL`（0x21000）。SYSTEM/Administrators 保留完全访问权；不暴露任何内存、句柄或终止权限。这不会削弱 M4 身份策略：位于 `Program Files\RustVPN` 之外的映像仍然需要有效的 RustVPN 签名，调试构建仍然需要仅限调试的同级规则。

以标准用户身份使用 `packaging\windows\verify-client-access.ps1`：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass `
    -File .\verify-client-access.ps1
```

成功时会打印服务器映像以及：

```text
RESULT: OK (pipe, process query, installed image, admin/SYSTEM owner and Hello v2 all verified)
```

以非成员身份（或在从 `RustVPN` 移除该账户之后）运行，以确认访问被拒绝。守护进程在此探测过程中从不发送口令；它只验证可达性和身份。

---

## 4. Wintun

软件包只附带 Wintun 0.14.1 amd64：

- SHA-256 `e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce`；
- `licenses\wintun-LICENSE.txt`（WireGuard LLC Prebuilt Binaries License）；
- `licenses\wintun-VERSION.txt` 和 `wintun-SHA256SUMS.txt`。

`rustvpn-net` 默认使用绝对路径 `C:\Program Files\RustVPN\wintun.dll`，并在加载前校验哈希，因此 SCM 工作目录（`System32`）无法重定向加载。使用不同 DLL 的构建或包会被构建脚本和守护进程双方拒绝。Wintun 驱动本身由 Wintun API 在首次创建适配器时安装；无需重启。

---

## 5. 版本、升级与降级

### 映射

Cargo/Tauri 使用 `0.2.0`；MSI `ProductVersion` 为数字：

| 语义版本 | MSI ProductVersion |
| --- | --- |
| `0.2.0` | `0.2.0.0` |
| `0.2.0-beta.2` | `0.1.99.1`（上一个 beta） |
| 之后的 beta | 显式的递增 `-MsiVersion` |

`0.2.0` 会升级之前的 `0.2.0-beta.2` 构建。Windows Installer 在排序时忽略第四个字段；若两个预发布构建必须按特定顺序升级，请传入递增的 `-MsiVersion`。语义版本会显示在产品名称、`HKLM\Software\RustVPN\Client\Version`、GUI、`docs\VERSION.txt` 以及产物名称中。

### 升级

正常安装较新的 MSI（交互式或 `/qn`）。该包使用 `MajorUpgrade` 并设置 `AllowSameVersionUpgrades="yes"`：

1. 在替换文件之前停止旧服务；
2. 移除旧组件并安装新二进制/Wintun DLL；
3. 重新运行组辅助脚本（幂等）；
4. 启动新服务并重新应用故障恢复。

MSI 会关闭 GUI（`CloseApplication`，10 秒超时），以便替换其 exe。配置文件、凭据管理器条目和 `RustVPN` 组会被保留。守护进程的干净停止会在升级前移除任何活动的网络状态；**如果你需要维护窗口保证，请不要在隧道活动期间升级**。

### 降级

较低的 `ProductVersion` 会被阻止：

> 已安装更新版本的 RustVPN。请在安装此较旧构建之前先卸载它。

要回滚，请卸载较新构建并安装较旧的 MSI。配置文件保持兼容（配置 YAML 格式未变），但使用了较旧 GUI 无法理解的字段的配置文件可能会在 `profile_errors` 中被报告。

### 检查已安装版本

```powershell
(Get-ItemProperty 'HKLM:\Software\RustVPN\Client').Version
(Get-ItemProperty 'HKLM:\Software\RustVPN\Client').MsiVersion
Get-Content 'C:\Program Files\RustVPN\docs\VERSION.txt'
```

---

## 6. 签名与 SmartScreen

发布构建应使用 Authenticode SHA-256 和 RFC 3161 时间戳对 GUI、守护进程和 MSI 进行签名。证书和私钥从不存储在仓库中。构建过程会读取：

| 变量 | 含义 |
| --- | --- |
| `RUSTVPN_SIGN_CERT_THUMBPRINT` | `CurrentUser\My` 中的 SHA-1 指纹 |
| `RUSTVPN_SIGN_CERT_FILE` | `.pfx`/`.p12` 路径 |
| `RUSTVPN_SIGN_CERT_PASSWORD` | PFX 密码 |
| `RUSTVPN_SIGN_CERT_PASSWORD_FILE` | 包含 PFX 密码的受保护文件 |
| `RUSTVPN_TIMESTAMP_URL` | 时间戳服务器，默认 `http://timestamp.digicert.com` |
| `RUSTVPN_NO_TIMESTAMP` | `1` 为本地开发构建禁用时间戳 |
| `RUSTVPN_SIGNTOOL` | 显式指定 `signtool.exe` |

该脚本在打包前对可执行文件签名，并在链接后对 MSI 签名，然后用 `signtool verify /pa` 校验每个产物。如果未配置证书，它**不会**假装签名：

- `Get-AuthenticodeSignature` 必须确认文件为 `NotSigned`；
- 写入 `dist\windows\UNSIGNED.txt`；
- 产品注释、`docs\SIGNING.txt` 和 `BUILD-INFO.txt` 会注明 "Unsigned development build"（未签名的开发构建）。

### 自签名开发签名

在获得 EV/OV 证书之前，专用的 Windows 构建主机可以使用自签名证书进行本地开发和 VM 测试。这可以端到端验证签名流程；但**不适合**公开发布。

在已提权的构建主机上：

```powershell
# 从 packaging\windows 目录
.\create-dev-cert.ps1
.\trust-dev-cert.ps1 -CertFile C:\rustvpn-signing\rustvpn-dev.cer

# 从仓库根目录（cargo 构建需要 CWD 中有 Cargo.toml）
$env:RUSTVPN_SIGN_CERT_FILE = 'C:\rustvpn-signing\rustvpn-dev.pfx'
$env:RUSTVPN_SIGN_CERT_PASSWORD_FILE = 'C:\rustvpn-signing\dev-cert.password'
$env:RUSTVPN_NO_TIMESTAMP = '1'
.\packaging\windows\build-msi.ps1 -WintunDir C:\rustvpn-dev\vendor\wintun
```

`create-dev-cert.ps1` 会创建一个有效期为三年的自签名代码签名证书（`CN=RustVPN Development`、SHA-256、Code Signing EKU、DigitalSignature 密钥用法），并将 PFX、密码和公共 `.cer` 存放在 `C:\rustvpn-signing` 下，ACL 仅限 Administrators/SYSTEM。它从不写入仓库内部，也从不打印密码。本地构建的时间戳是可选的；`-NoTimestamp` 等价于 `RUSTVPN_NO_TIMESTAMP=1`。

在测试 VM 上安装之前，将公共 `.cer` 导入到机器的 `Root` 和 `TrustedPublisher` 存储（需提权）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\trust-dev-cert.ps1 `
    -CertFile .\rustvpn-dev.cer
Get-AuthenticodeSignature 'C:\Program Files\RustVPN\rustvpn-clientd.exe'
```

`Status` 必须为 `Valid`；签名者主体包含 `RustVPN Development`，因此 GUI 在发送口令前的发布者检查会接受该守护进程。测试完成后，卸载 MSI 并从两个存储中移除证书：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\trust-dev-cert.ps1 `
    -CertFile .\rustvpn-dev.cer -Remove
```

> **警告：**自签名构建仅供开发/测试使用。除非手动导入证书，否则其他机器会拒绝它们。公开发布仍然需要 EV 或 OV 证书、时间戳服务器以及发布者/证书固定。完成后请卸载测试 MSI，并从测试主机移除开发证书。

未签名的以及新签发的 OV 证书会在信誉积累之前触发 SmartScreen 的 "Unknown publisher"（未知发布者）警告。正式分发应使用 EV 证书（硬件令牌或云 HSM）和时间戳服务器。企业部署还应在部署策略中校验签名者指纹。主体包含 "RustVPN" 的证书会被 GUI 的可移植二进制规则接受；固定确切的证书是 M6 的加固项。

---

## 7. 卸载与保留项

```powershell
msiexec /x .\RustVPN-0.2.0-x64.msi /qn /l*v uninstall.log
```

MSI 会：

1. 向 `rustvpn-clientd` 发送停止信号并等待；正常停止会移除非路由状态（NRPT/DNS/度量/IPv6），而路由/地址会被延后处理；
2. 删除服务注册（`DeleteServices`）；
3. 在移除文件之前运行仅用于卸载的 `--cleanup` 辅助程序；它会等待服务的 StopPending 窗口，然后清除延后的防环路路由和 `netstate.json`；
4. 移除 `Program Files\RustVPN`；
5. 移除开始菜单/桌面快捷方式以及 MSI 注册表值。

按设计保留：

- `%LOCALAPPDATA%\RustVPN\profiles` 中的按用户配置文件；
- 按用户的凭据管理器条目；
- 本地 `RustVPN` 组及其成员关系；
- `%ProgramData%\RustVPN`（守护进程日志）。卸载的 `--cleanup` 动作会在可能时移除崩溃恢复状态文件和延后的主机路由；加固后的日志目录本身会被保留。管理员可以手动移除该目录。

卸载**不会**移除仍被其他进程打开的 Wintun 适配器；RustVPN 会在停止时关闭自己的适配器。如果某次崩溃留下了适配器或路由，请在卸载前先启动一次服务，或使用 M6 恢复检查。

---

## 8. 验收命令

不连接隧道的最小安装后检查：

```powershell
# 服务 + 恢复 + 自动启动
sc.exe qc rustvpn-clientd
sc.exe qfailure rustvpn-clientd

# 组与成员关系（在标准用户探测之前注销/重新登录）
Get-LocalGroup RustVPN
Get-LocalGroupMember RustVPN

# 载荷与 Wintun 固定
Get-ChildItem 'C:\Program Files\RustVPN'
(Get-FileHash 'C:\Program Files\RustVPN\wintun.dll' -Algorithm SHA256).Hash

# 管道/进程身份/Hello（分别以 Administrator 和组成员身份运行）
powershell -NoProfile -ExecutionPolicy Bypass -File .\verify-client-access.ps1

# 签名状态
& '<Windows SDK>\signtool.exe' verify /pa 'C:\Program Files\RustVPN\rustvpn-clientd.exe'
& '<Windows SDK>\signtool.exe' verify /pa .\RustVPN-0.2.0-x64.msi
```

MSI 静态检查（不安装服务）：

```powershell
.\packaging\windows\verify-msi.ps1 `
    -MsiPath .\dist\windows\RustVPN-0.2.0-x64.msi `
    -ExpectedMsiVersion 0.2.0.0
```

它会执行 `msiexec /a` 解包、检查载荷，并查询 `ProductVersion`、`ALLUSERS`、`ServiceInstall` 和 `ServiceControl` 表；`dark.exe` 输出会被检查是否包含 `--cleanup` 卸载动作、`sc.exe` 故障恢复命令，以及快捷方式/组/升级元素。

---

## 9. 故障排查

| 症状 | 原因 / 处理 |
| --- | --- |
| 安装因 WebView2 消息而停止 | 安装 Evergreen runtime，然后重试。 |
| GUI："service is not installed or not running"（服务未安装或未运行） | `Get-Service rustvpn-clientd`；检查 `%ProgramData%\RustVPN\clientd.log`；`Start-Service rustvpn-clientd`。 |
| GUI/CLI：管道访问被拒绝 | 将账户加入 `RustVPN` 并注销/重新登录。如果安装程序无法创建该组，服务会 fail-closed 且安装回滚；检查 `%TEMP%\RustVPN-setup-group.log`。 |
| 守护进程日志：无法加载 Wintun / 哈希不匹配 | 重新安装；验证 DLL 哈希以及文件确为 `C:\Program Files\RustVPN\wintun.dll`。 |
| 升级后服务无法启动 | 读取 `%ProgramData%\RustVPN\clientd.log` 和事件查看器；故障策略会重试三次。确认之前的服务已停止。 |
| MSI 升级被阻止 | 已安装较新的 ProductVersion；请卸载它，或使用显式更高的 `-MsiVersion` 构建。 |
| 未签名构建警告 | 无证书时的预期行为；见第 6 节。 |
| GUI 连接到开发守护进程 | 控制台模式必须使用非生产的 `-socket`；用 `RUSTVPN_CLIENTD_SOCKET` 将 GUI 指向同一个管道。守护进程会授予其自身用户查询访问权；调试同级规则仅在调试构建中允许未签名的同级进程。 |

日志：`%ProgramData%\RustVPN\clientd.log`（服务）、stderr（控制台）。安装程序的组辅助脚本记录到 `%TEMP%\RustVPN-setup-group.log`。

---

## 10. 构建与 CI

构建前提条件和打包设计见
[`packaging/windows/README.md`](../../packaging/windows/README.md)。摘要：

```powershell
$env:CARGO_TARGET_DIR = 'D:\rustvpn-dev\target-m5'
.\packaging\windows\build-msi.ps1
```

`.github/workflows/windows-client.yml` 会在 `windows-latest` 上使用固定的 Wintun DLL 构建并检查未签名 MSI，但从不安装它。现有的 `windows-shim.yml` 原型工作流是独立的。

---

## 11. 已知缺口（M6）

- 一次真实的分离隧道 E2E（纯/UDP、已安装的 MSI/服务、握手、ping、双向 TCP、路由/DNS/IPv6 观测）已通过两次。
- **严重：**发送 `Disconnect` 使 Windows 10 验收主机在 2 次尝试中的 2 次都丢失了全部网络连接（ARP/SSH/RDP 不可达）。第一次中断没有 Kernel-Power 41，也没有可用的睡眠状态；主机后来被干净关闭并重启。守护进程日志在中断之前已到达 `tunnel stopped`/`disconnected`，因此清理命令（在 Wintun 适配器仍打开时移除路由/地址）、Wintun/NDIS 适配器拆除，以及断开后立即进行的操作系统网络查询（WMI/netsh）都是嫌疑点。
- **工作区中的拆除修复（审查 P1/P2 修复，未提交，尚未在 Windows 上验证）：**
  1. `Session::close` 现在是异步的，会取消**并 join**每个对等任务；任务不再保留最后一个 `Arc<Tap>`，因此适配器关闭是确定性的。此外，`PeerHandle` 即使在从未调用 `shutdown` 的情况下也会在 Drop 时取消其任务（服务器显式解除此守卫，因为它在自己的条目中保留取消令牌）。
  2. Windows shim 专用的阻塞式 Wintun 读取器会在任何路由/DNS 命令运行之前被显式 join（`Tap::stop_reader`）。被取消的 `ShimPump::recv` 会恢复其接收端，因此重连/复用适配器仍可接收。
  3. 断开路径不再在关闭**之前**发出 `Remove-NetIPAddress`：它会移除 NRPT、DNS、分离/默认路由（防环路 `/32` 最后）、接口度量和 IPv6 防火墙规则，但保留配置文件地址，且尚未清除 `netstate.json`。
  4. 接下来关闭 Wintun 会话/适配器。只有之后 `ConnectionCleanup::finish` 才删除状态文件。对于**新建的**适配器（`created=true`），地址和已连接路由随设备一起移除；对于**预先存在的**适配器（`created=false`，是打开而非创建），地址只在会话/句柄关闭之后移除，若该移除失败则保留状态文件。
  5. 适配器关闭之后不再运行任何 `Get-Net*`/PowerShell/netsh 查询；`idle` 状态最后发布。IPC `Disconnect` 确认仅表示命令已入队——引擎先发布 `disconnecting`，拆除后再发布 `idle`。
  安装失败回滚被推迟到引擎：它停止对等任务/读取器，回滚返回的部分状态，关闭适配器，然后清除状态。前状态清理在适配器打开**之前**运行；若状态仍然存在则安装拒绝，因此不会有任何 `Remove-Net*` 针对活动的 Wintun 会话运行。单元测试在 Linux 上覆盖了这些顺序和 `created` 策略；Linux 拆除行为未变。
- **仍未验证：**这是一个代码层面的假设。请勿在你无法物理恢复的主机上使用连接/断开。必须在状态文档所规定的矩阵于一次性 VM 上运行之后，才可使用物理主机：
  (1) 不进行操作系统查询地断开，等待 120 秒，检查 ARP/ping/SSH；(2) 延迟 60 秒后查询；(3) 二分旧构建（仅关闭适配器 vs 仅移除地址）；(4) 注入清理失败 + 守护进程重启；(5) 安装失败回滚；(6) 预先存在的（`created=false`）适配器断开以及关闭后移除地址；(7) 读取被取消后重连/复用适配器；(8) IPC `disconnecting`/`idle`；(9) 全隧道 DNS/NRPT/IPv6 断开。如果 VM 仍然挂起，则原因是 Wintun/NDIS 关闭本身，而非显式的地址移除。断开清理、崩溃恢复、全隧道 DNS/NRPT/IPv6、恢复/网络切换以及性能仍未验证；见状态文档。
- 如果某测试主机被遗留安装了此构建，请在验证网络状态文件已清理后卸载测试 MSI，并删除任何临时凭据/配置目录。
- kill-switch 和 MSS clamp 在 Windows 上仍不受支持/已禁用。
- ARM64 未打包。
- 服务缺少事件日志集成；文件日志是主要手段。
- 可移植已签名守护进程的证书固定尚未实现；安装路径检查是主要规则。
- Authenticode 签名已使用开发自签名证书端到端验证（第 6 节），但正式的 EV/OV 证书、发布的时间戳以及发布者/证书固定仍属于未来工作。开发签名构建不用于公开发布。
- 若两个 beta 必须按顺序升级，预发布 MSI 版本需要显式递增的 `-MsiVersion`。
- 按设计，MSI 在卸载时不会移除 `RustVPN` 组或 `%ProgramData%\RustVPN`。