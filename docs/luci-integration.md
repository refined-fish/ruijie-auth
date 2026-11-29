# LuCI 对接契约

本文记录独立 feed 仓库 [`refined-fish/luci-app-ruijie-auth`](https://github.com/refined-fish/luci-app-ruijie-auth) 与核心之间的稳定边界。核心不直接链接 libuci/libubus，也不自行后台化；文件权限、配置事务、procd、rpcd 与页面均由 LuCI 仓库负责。若本文与 feed 当前代码冲突，应同时核对双方公开代码、稳定领域上下文与 ADR，不得继续沿用旧 RPC 名称。

## 建议文件布局

```text
/usr/bin/ruijie-auth
/etc/init.d/ruijie-auth
/etc/config/ruijie-auth
/etc/ruijie-auth/credentials.json  # root:root 0600，只保存账号密码
/var/run/ruijie-auth/config.json   # root:root 0600，tmpfs 中的完整运行配置
/var/run/ruijie-auth/state.json    # root:root 0600，核心原子更新
/usr/libexec/ruijie-auth-control   # 固定系统动作与 UCI-to-JSON 转换
/usr/share/rpcd/ucode/luci.ruijie-auth # 固定白名单方法
```

UCI 只保存启用状态、模式、接入服务、时间和探测等非敏感参数，不保存账号或密码。凭据由受限 rpcd 方法原子写入单独的 root-only 文件；任何 RPC 都不得提供“读回现有密码”能力，只返回是否已配置。LuCI 密码框为空表示不修改。

## procd 约束

- 使用 `procd_set_param command /usr/bin/ruijie-auth run --config /var/run/ruijie-auth/config.json`，并固定实例名为 `main`。
- 设置 `respawn`、`stdout 1`、`stderr 1` 和配置文件监视。
- 核心保持前台，不 fork、不写 PID 文件。
- 配置变化先生成候选完整 JSON 并执行核心 `validate-config`；成功后才替换运行配置并执行 `reload_service`/restart，无效候选不得停止旧进程。
- restart、refresh、清除凭据和注销必须二次确认旧 `main` 实例已经停止，不能只相信 init 命令返回码。
- SIGTERM 会取消网络请求并正常退出。

## LuCI/rpcd 白名单

对象名固定为 `luci.ruijie-auth`，只暴露以下 11 个方法，不允许 Web 前端拼接任意 CLI 参数、路径或日志过滤条件：

| RPC 方法 | 固定行为 | 凭据行为 |
|---|---|---|
| `status` | 返回 procd 状态与脱敏 state JSON | 不读取 |
| `credential_status` | 返回 `configured` 布尔值 | 不回读 |
| `discover` | 执行只读 `discover` | 不提交 |
| `services` | 执行只读 `services`，在线时可返回缓存列表 | 不提交 |
| `once` | 守护未运行时执行一次在线保证 | 从 root-only 文件使用 |
| `refresh` | 停止守护、执行刷新、之后恢复已启用守护 | 从 root-only 文件使用 |
| `apply_credentials` | 验证候选配置后原子更新账号密码 | 写入但永不返回 |
| `clear_credentials` | 停用并停止守护后删除凭据 | 删除 |
| `logout_and_disable` | 先持久停用并停止守护，再执行注销 | 从 root-only 文件使用 |
| `restart` | 验证当前配置、确认停机后启动新实例 | 从 root-only 文件使用 |
| `logs` | 返回固定服务最近 200 条二次脱敏日志 | 不读取 |

ACL 必须与上述只读 5 项、写入 6 项精确对应。不要授予 `fs.exec_direct` 或任意参数命令执行权限。

## JSON 状态

`schema_version` 当前为 `1`。LuCI 应以 `code` 驱动 UI，以 `message` 作辅助说明，不应解析日志文本。

推荐映射：

| `state` / `code` | LuCI 展示 |
|---|---|
| `online` | 在线 |
| `degraded` / `probe_failed` | 探测异常，等待阈值 |
| `authenticating` | 正在认证 |
| `refreshing` | 计划刷新中 |
| `network_unavailable` | 网络链路不可用 |
| `credentials_rejected` | 凭据错误，等待用户修改 |
| `service_rejected` | 接入服务已变化，展示实时列表 |
| `captcha_required` | 需要交互，停止自动重试 |
| `portal_untrusted` | 门户不在白名单 |
| `portal_unreachable` | 门户暂不可达，将按指数退避重试且未发送凭据 |
| `portal_unsupported` | 门户响应不符合受支持协议，将低频复查且未发送凭据 |
| `services_unavailable_online` | 当前在线但尚无接入服务缓存，等待下次门户出现 |

状态文件不会包含密码、账号、完整门户 query、MAC、RSA 密文或 `userIndex`。可包含门户 base URL、已选接入服务、接入服务缓存、上次成功时间和下次动作时间。

## UCI 到 JSON 映射

建议 UCI 只负责用户配置，适配器执行严格转换：

```text
enabled                 -> 是否启动 procd 实例
password_mode           -> password_mode
service                 -> service
mode                    -> mode
refresh_at              -> refresh_at 数组
probe_interval          -> probe_interval
failure_threshold       -> failure_threshold
request_timeout         -> request_timeout
retry_initial           -> retry_initial
retry_max               -> retry_max
refresh_delay           -> refresh_delay
portal_hint             -> portal_hint（只允许无 query/fragment/userinfo 的 HTTP/HTTPS 基础地址）
kick_other_sessions     -> kick_other_sessions
allow_unverified_scheduled_refresh -> allow_unverified_scheduled_refresh
trusted_portal_hosts    -> trusted_portal_hosts 数组
probes                  -> probes 数组
```

账号和密码不经过 UCI 映射，由 `apply_credentials` 单独提交。前端接入服务选择器使用 `services` 返回的 `name` 作为值、`display_name` 作为标签。保存后每次认证仍要调用实时 `getServices` 重新验证，不能盲用缓存。
