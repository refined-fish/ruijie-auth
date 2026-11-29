# 当前 ePortal 协议证据

本文只描述一次私有 HAR 抓包、受支持门户的实时接口和对应前端 JavaScript 已验证的行为，不作为所有锐捷产品的通用协议声明。私有抓包不属于项目源码，也不得发布或用作测试夹具。

## 流程

```text
HTTP captive probe
  -> 30x / HTML / JavaScript 跳转
  -> /eportal/index.jsp?<本次网络上下文>（若返回同主机 30x/HTML 升级则继续跟随至 https://.../eportal/index.jsp?<本次网络上下文>）
  -> POST InterFace.do?method=pageInfo
  -> POST InterFace.do?method=getServices
  -> POST InterFace.do?method=login
  -> getOnlineUserInfo: wait
  -> getOnlineUserInfo: success
  -> online
```

认证页 query 中出现的字段包括 `wlanuserip`、`wlanacname`、`ssid`、`nasip`、`snmpagentip`、`mac`、`t`、`url`、`apmac`、`nasid`、`vid`、`port`、`nasportid`。程序在探测与 API 阶段优先使用 IPv4 拨号（目标本身为 IPv6 字面量时除外），避免双栈门户域名因隔离区 IPv6 不通或源地址族错配而失败；整段 query 作为短时不透明值保存于内存，不在日志、状态或配置中持久化。

## 编码

当前页面对 `userId`、RSA 密文、service 和完整 queryString 分别执行两次 JavaScript `encodeURIComponent`，然后直接拼成 `application/x-www-form-urlencoded` 请求体。实现使用逐字节兼容编码，不能用会把空格变成 `+` 的单层通用表单编码替代。

## 密码

`pageInfo` 当前实时返回：

- `passwordEncrypt=true`
- 5 个十六进制字符的指数
- 256 个十六进制字符的模数

前端将：

```text
password + ">" + query.mac
  -> 按 JavaScript UTF-16 code unit 反转
  -> 每两个 code unit 组成一个 16 位小端 digit
  -> 零填充到 126 code units
  -> 裸 RSA modular exponentiation
  -> 小写十六进制
```

该算法没有 OAEP 或 PKCS#1 padding。若部分新式部署或跳转查询串未携带 `mac`，实现与门户前端一致，回退使用固定默认值 `"111111111"` 参与拼接。实现已用门户原始 `security.js` 产生的固定脱敏向量验证 ASCII/Latin-1 路径。门户旧式大整数代码对高位 Unicode code unit 存在非标准截断，因此程序对这类密码 fail closed。

兼容模式 `password_mode=plaintext` 会显式提交 `passwordEncrypt=false` 和两次 URI 编码后的明文密码，与原始 shell 的可行路径一致。`auto` 不会因一次 RSA 登录失败而隐式降级；只有页面本身要求明文或用户明确选择 `plaintext` 才发送明文。

## 接入服务

当前 `getServices` 实时响应为 `serviceJson` 字符串，元素包含：

- `serviceName`：提交给 login 的内部值
- `serviceShowName`：UI 显示名
- `serviceDefault`

受测环境返回了多个接入服务选项。具体内部值和显示名不写死在协议实现中；每次认证必须重新取得并精确匹配。

## 成功、保活与登出

- login 的 HTTP 200 不是成功判据；必须要求业务 JSON `result=success`。
- login 响应提供 `userIndex` 和 `keepaliveInterval`。
- `getOnlineUserInfo` 可能先返回 `wait`，约两秒后再返回 `success`。
- 只有 `keepaliveInterval > 0` 时，前端才按分钟调用 `method=keepalive`。
- 当前真实响应为 `keepaliveInterval=0`，因此默认在线守护仅依靠外部 HTTP 探针检测，在线期间不再主动向认证门户发送轮询或会话恢复请求。
- `method=logout` 只提交单一 `userIndex`。计划刷新和主动注销前会按需恢复该值，不能用模糊字符串截取。

## 安全边界

部分受支持部署的入口与 API 已切换为 HTTPS，其余实例仍可能通过纯 HTTP 传输，且部分部署会在 HTTP 门户入口返回同主机 `302` 升级至 HTTPS。API 客户端仅允许同主机且不降级（禁止 `https -> http`）的重定向并同步升级门户上下文。结构指纹、同源/同主机限制与主机白名单可避免误把普通网页当门户，但不能抵御能够主动伪造门户的网络劫持；高风险环境应配置门户主机白名单，并使用与其他系统不同的校园网密码。
