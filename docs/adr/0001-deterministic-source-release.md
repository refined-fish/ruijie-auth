# 以确定性源码归档作为发布边界

核心版本发布时由项目脚本生成确定性的 `ruijie-auth-<version>.tar.gz`，并将同一文件作为 GitHub Release 附件发布；下游 feed 按 SemVer、下载地址和 SHA-256 固定它。这样既保留核心仓库独立构建，又避免跟随分支、Git 子模块、源码复制或平台自动生成归档带来的漂移。
