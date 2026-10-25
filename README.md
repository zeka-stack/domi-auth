---
published: 2026.10.25
---

# Domi Auth · 统一认证

Zeka Stack **统一认证服务 + 业务接入 SDK**（对应 fkh 体系中 v5-auth 的定位）。不使用已 EOL 的 Spring Security OAuth2，基于 kernel `JwtUtils` 自签 HS256 双令牌（access + refresh，轮换式刷新），客户端注册按 OAuth2 语义组织在用户中心 `sys_client`。

## 模块

| 模块 | 说明 |
| --- | --- |
| `domi-auth-server` | 认证服务（端口 **8081**）：无状态、无数据库；登录时经 `UmsClient`（HTTP，可换 RPC）回调 [domi-ums](../domi-ums) 取用户与角色 |
| `domi-auth-spring-boot` | 业务服务接入 SDK（core / autoconfigure / starter 三层）：引依赖即完成验签保护 |

## 令牌体系

- **access token**：默认 2h（按客户端配置）。claims 与 kernel `JwtUtils.PlayGround` 解析约定对齐（`user` / `user_name` / `roles` / `client_id`），追加 `token_type=access` 与 `jti`（保证多次签发唯一）。
- **refresh token**：默认 3h。**轮换式刷新**——每次返回全新令牌对；access 不能当 refresh 用，反之亦然。
- 一期无集中会话存储（踢下线/防重放留二期 SPI），令牌有效性由验签 + 有效期保证。

## 认证服务接口（8081）

| 方法 | 路径 | 说明 | 认证 |
| --- | --- | --- | --- |
| POST | `/api/auth/login` | `{username, password, clientId}` → 双令牌 + 用户信息（含 roleKeys） | 否 |
| POST | `/api/auth/refresh-token` | `{refreshToken}` → 全新令牌对 | 否 |
| GET | `/api/auth/current` | 当前用户最新资料 | 是 |
| POST | `/api/auth/logout` | 无状态登出（前端丢弃令牌） | 是 |

登录职责链（参照 fkh `AuthorizationManagerImpl`）：客户端校验（存在/启用/授权类型）→ 用户回调查询 → BCrypt 比对（统一错误码 4702，不暴露账号存在性）→ 状态校验 → 角色装配 → 双令牌签发。

## 业务服务接入（三步，SDK）

```xml
<dependency>
    <groupId>dev.dong4j</groupId>
    <artifactId>domi-auth-spring-boot-starter</artifactId>
    <version>3.0.0-SNAPSHOT</version>
</dependency>
```

```yaml
zeka-stack:
  auth:
    signing-key: ...        # 与认证服务一致(必填, 缺失启动失败)
    client-id: my-app       # 本应用客户端标识(校验令牌签发对象; 不配则跳过)
    ignore-url: [/api/public/**]
    endpoint-enabled: false # 可选: 启用内置 /login /refresh-token /logout 同源代理
```

- `AuthInterceptor` 拦 `/**`：验签 → `token_type=access` → clientId 一致性 → 写入 kernel `SecurityContextHolder` 与 request attribute（cubo-rest 的 `@CurrentUser` 参数注入、`@TokenRequired` 语义无缝复用）。
- Callback SPI：`LoginCallbackService` / `RefreshTokenCallbackService` / `LogoutCallbackService`，业务覆盖 Bean 即生效。
- 错误码 4720-4723（未登录/令牌无效/过期/客户端不匹配），与服务端 47xx 区间隔离。

## 快速启动

```bash
# 依赖链: MySQL → domi-ums(8082) → 本服务(8081)
cd domi-auth-server && JAVA_HOME=$(/usr/libexec/java_home -v 21) ./mvnw spring-boot:run
```

## 测试

```bash
./mvnw -f domi-auth-server test -Dmaven.test.skip=false -DskipTests=false
```

`AuthServiceTest` 5/5：登录 / 密码错误 / 无效客户端 / 刷新轮换与用途校验 / 伪造令牌拒绝。
