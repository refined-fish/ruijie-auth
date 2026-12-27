# ruijie-auth

面向当前已验证锐捷 ePortal 指纹的轻量跨平台自动认证程序。核心使用纯 Go 标准库、无 CGO、无 `curl`/Lua/Python 运行时依赖，可作为 Windows/Linux 前台程序运行，也可由 OpenWrt `procd` 托管，并为 LuCI 插件提供稳定的 JSON 接口。

项目主页：<https://github.com/refined-fish/ruijie-auth>

> 项目不会宣称兼容全部“锐捷”网络。不同学校可能使用 `InterFace.do`、`userV2.do`、Dr.COM 或深度定制协议；遇到未知门户时程序会拒绝提交凭据。

## 当前能力

- 使用多个标准 HTTP 探针并发检测，任意探针捕获门户跳转或两个探针确认在线即立即返回（默认优先 IPv4 拨号，避免双栈围墙花园的 IPv6 黑洞与源地址错配）。
- 识别 HTTP 30x、HTML meta refresh 和常见 JavaScript 门户跳转，并在发现落地页后继续跟随同主机 `http -> https` 协议升级。
- 自动取得本次 DHCP/接入会话生成的完整 ePortal 查询串，不要求用户填写服务器、IP、MAC 或 NAS 参数；缺失 `mac` 时按前端规范回退默认占位值。
- 实时调用 `pageInfo` 获取密码加密开关和 RSA 公钥，严格跟随门户指示执行动态 RSA 加密或明文提交，支持同主机无降级 API 重定向；绝不内置公钥。
- 兼容当前门户 `security.js` 的反转、小端分块、裸 RSA 算法。
- 实时调用 `getServices`，按服务内部值或页面显示名精确匹配接入服务。
- 登录后解析业务 JSON，并以 `500ms` 快速轮询容忍 `getOnlineUserInfo: wait -> success` 传播延迟。
- 服务端返回正数 `keepaliveInterval` 时才调用 ePortal keepalive；否则在线期间对门户保持零轮询，只做外部探针连续守护。
- **不停发分级重试机制**：
  - 网络不可达、门户暂不可达或返回临时维护页等未成功认证的链路故障，保持常规 `probe_interval`（默认 `5s`）频率快速重试，链路恢复后第一时间自动联网；
  - 账号/密码/接入服务被拒绝或要求验证码等已抵达认证服务器的业务拒绝，使用 `retry_initial` 到 `retry_max`（默认 `1m` → `3m` 带抖动）指数延长重试间隔，避免高频请求引起服务器风控，且在外部改密或解除限制后可自动恢复。
- 账号、密码、RSA 密文、完整门户查询串、MAC 和 `userIndex` 不进入日志或状态文件。

## 支持目标

当前构建脚本只产生用户要求的三个目标：

| 目标 | 文件 | 当前实测体积 |
|---|---|---:|
| Windows x86_64 | `ruijie-auth-windows-amd64.exe` | 约 6.1 MB |
| Linux x86_64 | `ruijie-auth-linux-amd64` | 约 6.0 MB |
| Linux arm64 | `ruijie-auth-linux-arm64` | 约 5.8 MB |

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

4. 前台连续守护：

   ```powershell
   .\ruijie-auth-windows-amd64.exe run --config .\config.json
   ```

Linux 命令相同，只需换成对应二进制路径。守护程序保持前台运行，Windows 服务、systemd 或 OpenWrt procd 负责生命周期管理。

## 配置

程序使用一个 JSON 配置文件保存账号和运行参数。配置文件是纯文本，可用记事本、Visual Studio Code 等编辑，不要使用 Word；确保编码为 UTF-8。

### 第一次配置只需要改三项

大多数用户应先复制 [`config.example.json`](config.example.json)，然后只修改下面三项：

```json
{
  "username": "你的校园网账号",
  "password": "你的校园网密码",
  "service": "登录网页上选择的接入服务"
}
```

实际文件应保留模板中的完整字段，初次使用推荐保持：

```json
{
  "schema_version": 1,
  "username": "请替换为账号",
  "password": "请替换为密码",
  "service": "请替换为登录页面上的接入服务名称",
  "probe_interval": "5s",
  "failure_threshold": 1,
  "request_timeout": "5s",
  "retry_initial": "1m",
  "retry_max": "3m",
  "state_file": "ruijie-auth-state.json"
}
```

保存后先验证：

```powershell
.\ruijie-auth-windows-amd64.exe validate-config --config .\config.json
```

看到 `"ok":true` 和 `"code":"config_valid"` 表示配置正确。`schema_version` 必须保持数字 `1`，它不是软件版本号（如 `0.3.0`）。程序会拒绝未知字段，请勿保留已移除的历史配置字段。

### 账号、密码和接入服务

| 字段 | 应该填写什么 | 说明 |
|---|---|---|
| `username` | 浏览器认证页中使用的账号 | 必填。不会写入日志或状态文件。 |
| `password` | 对应密码 | 必填。文件本身保存明文密码，注意目录与权限保护。 |
| `service` | 登录网页中显示的接入服务名称或内部值 | 必填，每次认证时与门户实时返回的列表精确匹配。 |

已在线且还没有接入服务缓存时，`services` 命令会返回 `services_unavailable_online`。门户出现后可执行：

```powershell
.\ruijie-auth-windows-amd64.exe services --config .\config.json
```

### 连续守护、快返与防风控参数

时间参数使用 Go duration 写法：`ms`、`s`、`m`、`h`。

| 字段 | 默认值 | 实际作用 | 建议 |
|---|---:|---|---|
| `probe_interval` | `5s` | 两轮联网检查间隔，以及链路/门户不可达时的重试间隔 | 默认仅检查外部 HTTP 探针，在线时 0 门户请求；不建议低于 `3s` |
| `failure_threshold` | `1` | 连续多少轮明确捕获门户跳转后才提交认证 | `1` 可实现秒级恢复；网络频繁闪断时可设为 `2` |
| `request_timeout` | `5s` | 单次 HTTP 请求最长等待时间 | 保持默认 |
| `retry_initial` | `1m` | 账号密码、接入服务或验证码被门户拒绝后的首次冷却等待 | 避免短时间内高频重放失败登录触发风控 |
| `retry_max` | `3m` | 门户持续拒绝时指数退避等待上限（必须 ≥ `retry_initial`） | 既避免风控，又能在外部改密或解除限制后数分钟内自动恢复 |

程序并发请求探针；至少两个探针匹配预期即刻提前返回在线，或任意探针明确捕获认证跳转即刻提前返回进入认证。因此正常探测耗时在数十毫秒内，“网络不可达”或“门户维护中”绝不消耗长冷却等待，而会按 `probe_interval` 在链路恢复后 5 秒内重新上线。

### 状态文件

`state_file`（默认 `ruijie-auth-state.json`）保存在线状态、门户基础地址、接入服务缓存、上次成功时间与下次重试时间，不包含账号、密码、完整认证 query、MAC、RSA 密文或 `userIndex`。

### 自定义联网探针（高级）

模板未写出 `probes` 时，程序内置四个纯 HTTP 探针。自定义示例：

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

探针必须使用 `http://`，不能改为 HTTPS，以便观察校园网劫持跳转。至少保留一个探针，建议保留两个以上。

## 命令与退出码

```text
ruijie-auth run             --config FILE [--post-auth-hook FILE]
ruijie-auth once            --config FILE [--post-auth-hook FILE]
ruijie-auth logout          --config FILE
ruijie-auth discover        --config FILE
ruijie-auth services        --config FILE
ruijie-auth validate-config --config FILE
ruijie-auth status          --state-file FILE
ruijie-auth version
ruijie-auth help [COMMAND]
```

`--config -` 可从标准输入读取完整 JSON。`discover` 和 `services` 允许不填 `username`、`password` 和 `service`。`--post-auth-hook` 供系统服务管理器（如 OpenWrt `procd`）指定固定的无参数可执行文件路径，仅在刚通过门户完成认证上线时由进程直接调用（不经 shell，也不写入 `config.json`）。

| 命令 | 具体行为 | 是否需要完整账号配置 |
|---|---|---:|
| `run` | 前台运行连续守护程序 | 是 |
| `once` | 检查一次；已在线直接成功，发现支持门户时认证一次后退出 | 是 |
| `logout` | 注销当前门户会话并退出 | 是 |
| `discover` | 只读探测网络与受支持 ePortal | 否 |
| `services` | 只读获取实时或缓存接入服务列表 | 否 |
| `validate-config` | 校验完整配置 | 是 |
| `status` | 读取 `--state-file` 脱敏状态文件 | 否 |
| `version` | 输出版本、提交和构建时间 | 否 |
| `help` | 输出帮助信息 | 否 |

| 退出码 | 含义 |
|---:|---|
| 0 | 成功 |
| 2 | 配置或命令错误 |
| 3 | 网络不可达/受限且未发现支持的门户 |
| 4 | 凭据、接入服务、在线会话冲突错误 |
| 5 | 需要人工处理，例如验证码或超长字符限制 |
| 6 | 门户协议不受支持 |
| 7 | 其他可重试/内部错误 |

## 构建

需要 Go 1.23 或更新版本。

Windows/PowerShell：

```powershell
.\scripts\build.ps1 -Version 0.3.0
```

Linux/POSIX shell：

```sh
VERSION=0.3.0 \
COMMIT="$(git rev-parse --short HEAD)" \
BUILD_DATE="$(date -u '+%Y-%m-%dT%H:%M:%SZ')" \
./scripts/build.sh
```

发布时使用确定性源码打包脚本：

```sh
./scripts/release-source.sh 0.3.0 ./dist
sha256sum ./dist/ruijie-auth-0.3.0.tar.gz
```

## OpenWrt / LuCI 对接

核心不依赖 UCI、ubus 或 LuCI。OpenWrt 系统集成由 [`refined-fish/luci-app-ruijie-auth`](https://github.com/refined-fish/luci-app-ruijie-auth) 负责。详细接口见 [`docs/luci-integration.md`](docs/luci-integration.md)。

## 安全说明与限制

- 对仅 HTTP 传输的旧门户，动态 RSA 能降低被动监听泄密，但公钥同样经 HTTP 下发；即使是 HTTPS 门户，首次 HTTP 探针劫持与 `http -> https` 跳转阶段仍暴露在本地链路。建议使用校园网独立密码。
- 门户旧式 RSA 对码点大于 255 的密码字符与 150 及以上字符存在非标准处理，程序会拒绝提交错密文并延长重试间隔。
- 不支持验证码自动识别、短信、二维码或运营商二级账号。
- 不包含多 WAN、策略路由或接口绑定。
- 私有 HAR 抓包已被 `.gitignore` 排除，切勿提交或发布。

协议证据见 [`docs/protocol.md`](docs/protocol.md)，参与开发见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。

## 许可证

本项目采用 [`GPL-2.0-only`](LICENSE) 许可。
