# 参与开发

感谢参与 `ruijie-auth`。项目只支持经过识别的 ePortal 协议，不应把“锐捷”品牌等同于所有部署。提交变更前请先阅读 [`docs/protocol.md`](docs/protocol.md)；涉及 OpenWrt 或 LuCI 接口时还需阅读 [`docs/luci-integration.md`](docs/luci-integration.md)。

## 开发环境

- Go 1.23 或更新版本。
- 核心仅使用 Go 标准库并保持 `CGO_ENABLED=0` 可构建。
- 不要引入要求特定桌面、网络管理器或 OpenWrt 运行时的核心依赖。

克隆仓库后可直接验证：

```sh
go test ./...
go vet ./...
```

构建 Windows amd64、Linux amd64 和 Linux arm64 三个目标：

Windows（PowerShell）：

```powershell
.\scripts\build.ps1 -Version dev
```

Linux/POSIX shell：

```sh
VERSION=dev ./scripts/build.sh
```

产物写入 `dist/`，不应提交到源码仓库。

## 安全与测试数据

- 不要提交真实账号、密码、接入服务名称、私有门户地址、完整认证 URL、MAC、会话令牌、HAR、运行状态或日志。
- 协议测试优先使用 `httptest` 和中性虚构数据；IP 示例使用文档保留地址，域名示例使用 `.invalid`。
- 未知门户、验证码以及无法验证的协议变化不会盲目发送凭据；遇到服务端拒绝时延长重试间隔，避免触发风控。
- 修改日志、错误或状态输出时，增加或保留相应的敏感信息防泄漏测试。

## 变更约定

1. 为行为变更添加或更新测试。
2. 对修改过的 Go 文件运行 `gofmt`。
3. 运行 `go test ./...` 与 `go vet ./...`。
4. 改动跨平台构建、版本注入或发布逻辑时，再执行 `./scripts/build.sh`。
5. 配置、命令、状态代码、协议边界或 LuCI 契约发生变化时，同步更新对应公开文档。

问题与合并请求请提交到 [GitHub 仓库](https://github.com/refined-fish/ruijie-auth)。公开问题中也不要粘贴配置文件、HAR 或认证网页的完整地址。

## 发布源码归档

发布者应使用确定性归档脚本，并把生成文件作为 GitHub Release 附件：

```sh
./scripts/release-source.sh 0.3.0 ./dist
sha256sum ./dist/ruijie-auth-0.3.0.tar.gz
```

脚本只收录公开、可构建源码、稳定开发文档和标准项目文件；agent 配置、过程记录和构建产物不会进入归档。相同版本、相同输入及相同 `SOURCE_DATE_EPOCH` 应生成相同 SHA-256。
