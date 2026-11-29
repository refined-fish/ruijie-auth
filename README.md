# ruijie-auth

面向当前已验证锐捷 ePortal 指纹的轻量跨平台自动认证程序。核心使用纯 Go 标准库、无 CGO、无 `curl`/Lua/Python 运行时依赖，可作为 Windows/Linux 前台程序运行，也可由 OpenWrt `procd` 托管，并为后续 LuCI 插件提供稳定的 JSON 接口。

项目主页：<https://github.com/refined-fish/ruijie-auth>

> 项目不会宣称兼容全部“锐捷”网络。不同学校可能使用 `InterFace.do`、`userV2.do`、Dr.COM 或深度定制协议；遇到未知门户时程序会停止并且不发送凭据。

## 当前能力

- 使用多个标准 HTTP 探针判断在线、受限网络和网络不可达（默认优先 IPv4 拨号，避免双栈围墙花园的 IPv6 黑洞与源地址错配）；不会把单次超时立即判成掉线。
- 识别 HTTP 30x、HTML meta refresh 和常见 JavaScript 门户跳转，并在发现落地页后继续跟随同主机 `http -> https` 协议升级。
- 自动取得本次 DHCP/接入会话生成的完整 ePortal 查询串，不要求用户填写服务器、IP、MAC 或 NAS 参数；缺失 `mac` 时按前端规范回退默认占位值。
- 实时调用 `pageInfo` 获取密码加密开关和 RSA 公钥；支持同主机无降级 API 重定向。
- 兼容当前门户 `security.js` 的反转、小端分块、裸 RSA 算法；绝不内置公钥。
- 提供 `auto`、`encrypted`、`plaintext` 三种明确密码模式；不会在加密失败后偷偷降级为明文。
- 实时调用 `getServices`，按服务内部值或页面显示名精确匹配接入服务。
- 登录后解析业务 JSON，并容忍 `getOnlineUserInfo: wait -> success` 的传播延迟。
- 服务端返回正数 `keepaliveInterval` 时才调用 ePortal keepalive；否则在线期间对门户保持零轮询，只做外部探针守护。
- 支持掉线重登、定时刷新、两者组合，以及默认关闭的“服务器明确提供可注销会话令牌时踢线”。
- 指数退避、随机抖动、响应体上限、统一超时；对网络/网关瞬态故障自动自愈，对凭据错误、渠道拒绝和验证码等业务拒绝立即熔断停发，避免触发风控。
- 账号、密码、RSA 密文、完整门户查询串、MAC 和 `userIndex` 不进入日志或状态文件。

## 支持目标

当前构建脚本只产生用户要求的三个目标：

| 目标 | 文件 | 当前实测体积 |
|---|---|---:|
| Windows x86_64 | `ruijie-auth-windows-amd64.exe` | 约 6.1 MB |
| Linux x86_64 | `ruijie-auth-linux-amd64` | 约 6.0 MB |
| Linux arm64 | `ruijie-auth-linux-arm64` | 约 5.7 MB |

Windows amd64 守护模式实测工作集约 13 MiB、私有内存约 16 MiB，空闲 CPU 接近 0。实际资源占用会随操作系统网络栈和认证周期略有变化。

## 快速开始

1. 复制配置模板：

   ```powershell
   Copy-Item .\config.example.json .\config.json
   ```

2. 填写 `username`、`password` 和 `service`。Linux/OpenWrt 上必须限制权限：

   ```sh
   chmod 600 config.json
   ```

3. 验证配置并执行一次在线保证：

   ```powershell
   .\ruijie-auth-windows-amd64.exe validate-config --config .\config.json
   .\ruijie-auth-windows-amd64.exe once --config .\config.json
   ```

4. 前台守护：

   ```powershell
   .\ruijie-auth-windows-amd64.exe run --config .\config.json
   ```

Linux 命令相同，只需换成对应二进制路径。守护程序保持前台运行，Windows 服务、systemd 或 OpenWrt procd 负责生命周期管理。

## 配置

程序使用一个 JSON 配置文件保存账号和运行参数。JSON 可以理解为“有严格标点规则的设置清单”。选择它是为了让 Windows、普通 Linux 和 OpenWrt 使用同一格式，并保持程序轻量、无额外运行库。

配置文件是纯文本，可用 Windows 记事本、Visual Studio Code、Notepad++ 等编辑，不要使用 Word。文件名不必固定，但下面示例统一使用 `config.json`。Windows 如果隐藏了扩展名，要确认文件没有被保存成 `config.json.txt`；记事本“另存为”时可把文件类型选为“所有文件”，编码选择 UTF-8。

### 第一次配置只需要改三项

大多数用户应先复制 [`config.example.json`](config.example.json)，然后只修改下面三项：

```json
{
  "username": "你的校园网账号",
  "password": "你的校园网密码",
  "service": "登录网页上选择的接入服务"
}
```

不要把上面这段不完整示例直接保存为配置文件。实际文件应保留模板中的其他字段。初次使用推荐保持：

```json
{
  "schema_version": 1,
  "username": "请替换为账号",
  "password": "请替换为密码",
  "password_mode": "auto",
  "service": "请替换为登录页面上的接入服务名称",
  "mode": "guard",
  "refresh_at": [],
  "probe_interval": "30s",
  "failure_threshold": 2,
  "request_timeout": "8s",
  "retry_initial": "5s",
  "retry_max": "5m",
  "refresh_delay": "3s",
  "state_file": "ruijie-auth-state.json",
  "portal_hint": "",
  "trusted_portal_hosts": [],
  "kick_other_sessions": false,
  "allow_unverified_scheduled_refresh": false
}
```

保存后先验证，不要直接启动长期守护：

```powershell
.\ruijie-auth-windows-amd64.exe validate-config --config .\config.json
```

看到输出中的 `"ok":true` 和 `"code":"config_valid"` 才表示格式正确。验证命令只检查配置，不会注销网络或提交登录请求。

`schema_version` 是程序识别配置格式用的版本号。当前必须保持：

```json
{
  "schema_version": 1
}
```

它不是软件版本号，不要改成 `0.2.0` 或其他数字。未来配置结构发生不兼容变化时，程序和文档会一起说明新的值。

### JSON 最容易写错的地方

- 字段名和文字必须使用英文双引号 `"`，不能使用中文引号 `“”`。
- 每一项之间要有英文逗号，但最后一项后面不能多写逗号。
- `true`、`false` 和数字不能加引号；时间和文字必须加引号。
- JSON 不允许写注释，不要加入 `// 说明` 或 `# 说明`。
- 定时时间必须写成字符串数组。正确写法是 `"refresh_at": ["04:15"]`，`[04:15]` 是无效 JSON。
- 多个时间写成 `"refresh_at": ["04:15", "12:30"]`。
- 密码中的反斜杠 `\` 在 JSON 中要写成 `\\`，双引号 `"` 要写成 `\"`。不确定时以 `validate-config` 的结果为准。
- 不要擅自增加拼错的字段。程序会拒绝未知字段，以免用户以为某项设置已经生效。

### 账号、密码和接入服务

| 字段 | 应该填写什么 | 建议 |
|---|---|---|
| `username` | 浏览器认证页中使用的账号 | 必填。账号不会写入日志或状态文件。 |
| `password` | 对应密码 | 必填。配置文件本身仍保存明文密码，不要发送给他人。 |
| `service` | 登录网页中显示的接入服务名称 | 必填，必须与当前门户提供的名称或内部值精确匹配。不要填写该服务之外的其他凭据。 |
| `password_mode` | 密码传输模式 | 新用户保持 `auto`。 |

`service` 不会被硬编码到程序中。每次真正认证时，程序都会重新读取门户提供的接入服务列表再匹配。如果接入服务名称填写错误，程序会返回 `service_rejected`，而不是猜测或改用其他服务。已在线且还没有接入服务缓存时，`services` 命令会返回 `services_unavailable_online`；这不会影响当前网络。门户再次出现后可执行：

```powershell
.\ruijie-auth-windows-amd64.exe services --config .\config.json
```

三种 `password_mode` 的区别：

| 值 | 行为 | 适用情况 |
|---|---|---|
| `auto` | 实时读取门户的 `passwordEncrypt` 设置；门户要求 RSA 时使用其最新公钥，否则按明文协议提交 | 推荐默认值，兼容性最好 |
| `encrypted` | 只允许门户实时提供的 RSA 路径；门户没有可用公钥时停止，不会偷偷发送明文 | 明确禁止明文时使用 |
| `plaintext` | 显式提交 `passwordEncrypt=false`，兼容原始 shell 脚本 | 仅在已知校园门户需要此方式时使用 |

即使选择 `encrypted`，部分未升级的门户仍可能使用 HTTP 传输；已启用 HTTPS 的门户在首次 HTTP 探针劫持或 `http -> https` 跳转阶段同样暴露于本地网络路径。建议校园网使用独立密码，不要与邮箱、支付或其他重要账号共用。

### 选择运行模式

| `mode` | 会做什么 | 推荐人群 |
|---|---|---|
| `guard` | 持续检查网络；连续失败达到阈值后自动重新认证；不会为了“刷新”主动断开正常网络 | 大多数用户，推荐从这里开始 |
| `scheduled` | 启动时保证在线，之后只在设定时间主动注销并重新认证；刷新失败后会继续恢复 | 只需要每天固定时间更新会话的用户 |
| `guard_and_scheduled` | 同时进行掉线守护和定时刷新 | 已完成真实刷新测试、且关键任务需要控制短暂断网时间的用户 |

三种模式启动时都会先检查一次网络。它们之后的行为有以下区别：

- `guard` 会按 `probe_interval` 持续检查；出现认证门户达到 `failure_threshold` 次后才重新认证。启动时网络尚未准备好也会继续等待和探测，因此适合随系统服务自动启动。
- `scheduled` 在启动检查失败时会临时进入恢复流程，直到网络可用或认证成功；恢复在线后不再持续守护普通掉线，只等待 `refresh_at`。到点刷新失败时会再次进入恢复流程。
- `guard_and_scheduled` 始终执行 `guard` 的持续检查，同时执行 `scheduled` 的到点刷新。

“网络不可达”表示探针完全没有收到响应，此时程序不会盲目提交账号密码。它会等待网络接口、DHCP、上级路由等恢复后再判断是否出现认证门户。

使用 `guard` 时，`refresh_at` 保持空数组：

```json
{
  "mode": "guard",
  "refresh_at": []
}
```

每天凌晨 4:15 刷新的写法：

```json
{
  "mode": "guard_and_scheduled",
  "refresh_at": ["04:15"]
}
```

时间使用运行程序那台机器的本地时间和 24 小时制。`00:30` 表示凌晨 12:30，`13:05` 表示下午 1:05。

计划刷新会短暂断网。默认的 `allow_unverified_scheduled_refresh=false` 是安全保护：如果本次启动后程序只检测到“已经在线”，但还没有亲自用当前配置成功认证过，它会跳过到点刷新，不会冒险先注销。日志代码为 `scheduled_refresh_skipped_unverified_credentials`。

只有在低风险时段手动执行并确认下面命令能自动恢复后，才考虑把该保护改成 `true`：

```powershell
.\ruijie-auth-windows-amd64.exe refresh --config .\config.json
```

若并不需要每天主动断线，保持 `mode=guard` 和 `allow_unverified_scheduled_refresh=false` 最稳妥。

### 掉线判断、超时和重试

时间参数使用 Go duration 写法：`s` 是秒，`m` 是分钟，`h` 是小时。例如 `10s`、`5m`、`1h`。不能写“10秒”或只写数字 `10`。

| 字段 | 默认值 | 实际作用 | 普通用户建议 |
|---|---:|---|---|
| `probe_interval` | `30s` | 两轮联网检查之间的间隔 | 默认平衡了恢复速度与低负载；不建议调至 `5s` 以下 |
| `failure_threshold` | `2` | 连续多少轮发现门户后才重新认证 | 保持 `2`，可过滤偶发网络抖动 |
| `request_timeout` | `8s` | 每个 HTTP 请求最长等待时间 | 保持默认；网络很慢时可适当增加 |
| `retry_initial` | `5s` | 可重试认证失败后的初始等待 | 保持默认 |
| `retry_max` | `5m` | 指数退避的最长等待 | 保持默认，避免故障时频繁请求门户 |
| `refresh_delay` | `3s` | 主动注销后等待认证门户重新出现的时间 | 保持默认；门户出现较慢时可改为 `5s` |

程序同时检查多个探针，至少两个探针返回各自预期内容才判定为正常联网。连续失败达到阈值后才认证，因此实际恢复时间通常略长于 `probe_interval × failure_threshold`，还要加上请求和门户响应时间。长期使用不建议把 `probe_interval` 调到 5 秒以下，以免产生不必要的网络请求。

`retry_initial` 不能大于 `retry_max`。遇到密码错误、接入服务错误或验证码等不可重试问题时，程序会停止盲目重试并要求用户处理。

### 状态文件

`state_file` 是程序自动生成的运行状态，不是第二份配置：

```json
{
  "state_file": "ruijie-auth-state.json"
}
```

- 普通用户保持默认，不要手工编辑。
- 使用常规 `--config .\config.json` 时，相对路径以配置文件所在目录为准。
- 状态文件保存在线状态、门户基础地址、接入服务缓存和最近成功时间，不保存账号、密码、完整认证 query、MAC、RSA 密文或 `userIndex`。
- 删除状态文件不会删除账号配置，但会丢失门户和接入服务缓存；程序需要等门户再次出现后重新发现。
- LuCI、服务管理器和监控脚本应读取它，而不是解析终端日志文本。

### 门户提示和主机白名单

| 字段 | 默认值 | 说明 |
|---|---|---|
| `portal_hint` | 空字符串 | 已知门户基础地址的可选提示，只帮助程序在“已经在线”时恢复会话上下文。掉线认证仍会自动读取最新跳转和网络参数。 |
| `trusted_portal_hosts` | 空数组 | 可选门户主机白名单。设置后，凭据只会发送到名单中的主机。 |

大多数用户可保持：

```json
{
  "portal_hint": "",
  "trusted_portal_hosts": []
}
```

程序会从系统联网探测触发的跳转中自动获得用户 IP、MAC、NAS 等本次接入参数，不要把这些短期信息手工写入配置，也不要从旧抓包复制完整认证 URL。

如果已经确认门户地址，可只填写基础地址，例如：

```json
{
  "portal_hint": "http://portal.example.invalid",
  "trusted_portal_hosts": ["portal.example.invalid"]
}
```

不要在 `portal_hint` 中粘贴带账号、MAC 或长查询串的 `index.jsp?...` 地址。白名单只填主机名、IP 或带端口的主机，不写 `http://`、路径或参数。更换学校、宿舍网络或门户服务器后，应重新核对该设置。

### 踢掉其他在线设备

```json
{
  "kick_other_sessions": false
}
```

默认关闭。打开后，只有服务器明确报告“已有在线会话”并同时提供可安全注销的会话令牌时，程序才会尝试关闭该会话并重新登录。如果服务器没有提供安全令牌，程序会返回 `kick_unsupported`，不会猜测或批量踢线。多账号、多个虚拟机和策略路由不属于当前版本职责。

### 自定义联网探针（高级）

模板没有写出 `probes` 时，程序使用四个内置的标准 HTTP 探针。普通用户不要修改。自定义格式示例：

```json
{
  "probes": [
    {
      "url": "http://connectivitycheck.platform.hicloud.com/generate_204",
      "status": 204
    },
    {
      "url": "http://www.msftconnecttest.com/connecttest.txt",
      "status": 200,
      "body_equals": "Microsoft Connect Test"
    }
  ]
}
```

探针必须使用 `http://`，不能改成 HTTPS，因为程序需要看到校园网劫持或重定向到认证页的过程。至少保留一个探针；实际建议保留两个以上来自不同服务商的探针。可选的 `body_equals` 要求响应正文完全一致，`body_contains` 只要求包含指定文字。

### 配置文件安全

- 配置文件含明文密码，不要上传到网盘、公开仓库、聊天记录或问题截图。
- 不要把密码写进命令行参数；程序设计为通过配置文件或标准输入读取。
- Linux/OpenWrt 使用 `chmod 600 config.json`，确保只有当前用户或 root 能读取。
- Windows 应把配置放在只有当前账户可访问的目录，不要放到公共桌面或共享文件夹。
- 发送报错信息时，只提供程序输出；不要发送配置文件、HAR 抓包或认证网页完整地址。
- 每次修改后重新运行 `validate-config`，再执行 `once`。只有确实需要主动刷新时才测试 `refresh`。

## 命令与退出码

```text
ruijie-auth run            --config FILE
ruijie-auth once           --config FILE
ruijie-auth refresh        --config FILE
ruijie-auth logout         --config FILE
ruijie-auth discover       --config FILE
ruijie-auth services       --config FILE
ruijie-auth validate-config --config FILE
ruijie-auth status         --state-file FILE
ruijie-auth version
ruijie-auth help [COMMAND]
```

`--config -` 可从标准输入读取完整 JSON。`help`、`--help`、`-h` 和各子命令的 `--help` 均不读取配置文件。所有命令向 stdout 输出一条 JSON；`run` 输出 JSON Lines 事件流。

| 命令 | 具体行为 | 是否需要完整账号配置 | 是否可能改变联网状态 |
|---|---|---:|---:|
| `run` | 以前台方式运行守护程序；实际守护行为由上文三种 `mode` 决定 | 是 | 可能；掉线时认证，计划刷新时会短暂断网 |
| `once` | 检查一次；已经在线时直接成功，发现支持的门户时认证一次，然后退出 | 是 | 只会尝试恢复联网，不会主动注销正常会话 |
| `refresh` | 安全恢复当前会话信息，主动注销，等待门户重新出现并再次认证 | 是 | 是，会短暂断网；应先在低风险时段测试 |
| `logout` | 注销当前门户会话并退出，不负责重新登录；守护仍在运行时可能马上被重新认证 | 是（保守安全校验） | 是，会保持离线直到其他程序重新认证 |
| `discover` | 以只读网络请求判断在线、网络不可达、受限网络或受支持的 ePortal，并在出现门户时校验协议指纹；仍会更新脱敏状态文件 | 否 | 否；不会提交凭据 |
| `services` | 门户出现时读取实时接入服务；已经在线时返回状态文件中的缓存，没有缓存则返回 `services_unavailable_online`；仍会更新脱敏状态文件 | 否 | 否；不会提交凭据 |
| `validate-config` | 完整检查认证与守护配置，成功时返回 `config_valid` | 是 | 否；不访问认证门户 |
| `status` | 读取 `--state-file` 指定的脱敏状态文件，不读取配置 | 否 | 否 |
| `version` | 输出版本、提交和构建时间 | 否 | 否 |
| `help` | 输出命令列表或某个命令的用法 | 否 | 否 |

`discover` 和 `services` 专门支持首次配置页面：配置中可以暂时没有 `username`、`password` 和 `service`。程序仍会拒绝未知字段，并严格检查它们实际使用的 `schema_version`、`probes`、`request_timeout`、`state_file`、`portal_hint` 和 `trusted_portal_hosts`。最小的首次发现配置可以只有：

```json
{
  "schema_version": 1
}
```

未写出的探针、请求超时和状态文件位置会采用默认值。守护模式、认证模式、重试和刷新时间只在完整配置命令中校验；因此接入服务发现成功并不代表完整认证配置已经正确，保存账号设置后仍必须执行 `validate-config`。

| 退出码 | 含义 |
|---:|---|
| 0 | 成功 |
| 2 | 配置或命令错误 |
| 3 | 网络不可达/受限且未发现支持的门户 |
| 4 | 凭据、接入服务、在线会话策略错误 |
| 5 | 需要人工处理，例如验证码 |
| 6 | 门户不受信任或协议不支持 |
| 7 | 其他可重试/内部错误 |

输出信封示例：

```json
{
  "schema_version": 1,
  "ok": false,
  "state": "interaction_required",
  "code": "captcha_required",
  "retryable": false,
  "interaction_required": true,
  "message": "portal requires interactive verification",
  "updated_at": "2026-07-28T12:00:00Z"
}
```

## 构建

需要 Go 1.23 或更新版本。

Windows/PowerShell：

```powershell
.\scripts\build.ps1 -Version 0.2.0
```

Linux/POSIX shell：

```sh
VERSION=0.2.0 \
COMMIT="$(git rev-parse --short HEAD)" \
BUILD_DATE="$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
./scripts/build.sh
```

产物写入 `dist/`。Linux 构建缓存使用 `${XDG_CACHE_HOME:-$HOME/.cache}/ruijie-auth/go-build/`；PowerShell 构建仍使用工作区 `.tmp/go-cache/`。两者都不会修改全局 Go 配置。

发布时应生成确定性源码附件，而不是让下游构建依赖 GitHub 自动生成归档：

```sh
./scripts/release-source.sh 0.2.0 ./dist
sha256sum ./dist/ruijie-auth-0.2.0.tar.gz
```

相同源码、版本和 `SOURCE_DATE_EPOCH` 会生成相同归档哈希。发布流程和收录边界见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。

## OpenWrt / LuCI 对接

核心不依赖 UCI、ubus 或 LuCI，避免破坏 Windows/Linux 构建。OpenWrt 系统集成由标准 feed 仓库 [`refined-fish/luci-app-ruijie-auth`](https://github.com/refined-fish/luci-app-ruijie-auth) 负责：

- feed 中的 `ruijie-auth` 包固定本仓库的 SemVer 源码归档及 SHA-256，并在用户当前 OpenWrt/ImmortalWrt 构建树中编译；
- `luci-app-ruijie-auth` 是独立界面包，依赖 `ruijie-auth`，选择界面包时会自动带入核心；
- 两个 GitHub 仓库独立发布，核心仓库也始终保留普通 Go 的三目标构建能力。

核心保持前台、响应 SIGTERM、状态原子写入、密码不进 argv。详细接口见 [`docs/luci-integration.md`](docs/luci-integration.md)。

## 安全说明与限制

- 对仅 HTTP 传输的旧门户或未配置白名单环境，动态 RSA 能降低被动监听泄密，但无法抵御主动中间人伪造。
- `password_mode=plaintext` 会按旧脚本方式发送 `passwordEncrypt=false` 和明文密码，只应给校园网使用独立密码。
- 自动认证前会验证 ePortal 路径、`pageInfo`、动态公钥、`getServices` 和 API 同源；高风险环境建议配置 `trusted_portal_hosts`。
- 当前门户旧式 RSA 对码点大于 255 的密码字符存在非标准截断。程序会安全拒绝这类密码，而不是循环提交错误密文。
- v1 不支持验证码、短信、二维码或运营商二级账号；这些场景返回 `interaction_required`。
- v1 不包含多 WAN、策略路由或接口绑定。多账号建议按需求使用独立虚拟机/容器及上层路由分流。
- 私有 HAR 抓包可能含可用于认证的敏感材料，已被 `.gitignore` 排除。不要发布、提交或用作测试夹具；建议完成验证后更换抓包时使用的密码。

协议证据和已验证边界见 [`docs/protocol.md`](docs/protocol.md)，参与开发请阅读 [`CONTRIBUTING.md`](CONTRIBUTING.md)。

## 许可证

本项目采用 [`GPL-2.0-only`](LICENSE) 许可。
