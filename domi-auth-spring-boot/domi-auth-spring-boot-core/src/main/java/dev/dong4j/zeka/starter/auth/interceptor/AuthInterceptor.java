package dev.dong4j.zeka.starter.auth.interceptor;

import dev.dong4j.zeka.kernel.auth.constant.AuthConstant;
import dev.dong4j.zeka.kernel.auth.context.SecurityContext;
import dev.dong4j.zeka.kernel.auth.context.SecurityContextHolder;
import dev.dong4j.zeka.kernel.auth.context.SecurityContextImpl;
import dev.dong4j.zeka.kernel.auth.entity.AuthorizationUser;
import dev.dong4j.zeka.kernel.auth.entity.ZekaClaims;
import dev.dong4j.zeka.kernel.auth.util.AuthUtils;
import dev.dong4j.zeka.kernel.auth.util.JwtUtils;
import dev.dong4j.zeka.kernel.common.util.StringUtils;
import dev.dong4j.zeka.starter.auth.AuthErrorCode;
import dev.dong4j.zeka.starter.auth.prop.AuthClientProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.jetbrains.annotations.NotNull;
import org.springframework.web.servlet.HandlerInterceptor;

/**
 * 统一认证拦截器(业务服务接入的核心).
 *
 * <p>校验链: 取 token(兼容 Authorization Bearer/X-Client-Token) → 验签 →
 * token_type 必须为 access → clientId 一致性(可选) → 写入 kernel
 * SecurityContextHolder 与 request attribute(CURRENT_LOGIN_USER),
 * 使 cubo-rest 的 @CurrentUser 参数注入与 @TokenRequired 语义无缝复用.
 * 校验失败抛 LowestException, 由统一异常处理器输出标准 Result.</p>
 *
 * <p>与 fkh AuthInterceptor 的差异: 一期无集中会话缓存(踢下线)与自动续期,
 * 令牌有效性完全由 JWT 验签 + 有效期保证, 二期经 AuthSessionService SPI 扩展.</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Slf4j
@RequiredArgsConstructor
public class AuthInterceptor implements HandlerInterceptor {

    /** 自定义令牌用途 claim(与 domi-auth TokenService 约定一致) */
    public static final String CLAIM_TOKEN_TYPE = "token_type";

    /** access 令牌类型值 */
    public static final String TOKEN_TYPE_ACCESS = "access";

    /** 认证配置 */
    private final AuthClientProperties properties;

    /**
     * 执行认证校验链.
     *
     * @param request  请求
     * @param response 响应
     * @param handler  处理器
     * @return 恒为 true(失败抛异常)
     */
    @Override
    public boolean preHandle(@NotNull HttpServletRequest request,
                             @NotNull HttpServletResponse response,
                             @NotNull Object handler) {
        String token = AuthUtils.getToken(request);
        AuthErrorCode.TOKEN_MISSING.isTrue(StringUtils.isNotBlank(token));

        Claims claims;
        try {
            claims = JwtUtils.getClaims(this.properties.getSigningKey(), token);
        } catch (ExpiredJwtException e) {
            throw AuthErrorCode.TOKEN_EXPIRED.newException();
        } catch (Exception e) {
            throw AuthErrorCode.TOKEN_INVALID.newException();
        }
        AuthErrorCode.TOKEN_INVALID.notNull(claims);

        // 仅接受访问令牌, 刷新令牌不能访问业务接口
        AuthErrorCode.TOKEN_INVALID.isTrue(
            TOKEN_TYPE_ACCESS.equals(String.valueOf(claims.get(CLAIM_TOKEN_TYPE))));

        // 客户端一致性: Token 签发对象必须与本应用一致
        if (StringUtils.isNotBlank(this.properties.getClientId())) {
            AuthErrorCode.CLIENT_MISMATCH.isTrue(this.properties.getClientId()
                .equals(String.valueOf(claims.get(ZekaClaims.CLIENT_ID))));
        }

        AuthorizationUser user = this.extractUser(claims);
        AuthErrorCode.TOKEN_INVALID.notNull(user);

        // 写入 kernel 上下文与 request attribute(供 @CurrentUser 参数解析)
        SecurityContext context = new SecurityContextImpl(user);
        SecurityContextHolder.setContext(context);
        request.setAttribute(AuthConstant.CURRENT_LOGIN_USER, user);
        return true;
    }

    /**
     * 请求结束清理 ThreadLocal 上下文, 防止线程池串号.
     */
    @Override
    public void afterCompletion(@NotNull HttpServletRequest request,
                                @NotNull HttpServletResponse response,
                                @NotNull Object handler, Exception ex) {
        SecurityContextHolder.clearContext();
    }

    /**
     * 从 claims 还原用户对象.
     *
     * @param claims 令牌载荷
     * @return 用户对象, 失败返回 null
     */
    private AuthorizationUser extractUser(Claims claims) {
        try {
            return JwtUtils.MAPPER.readValue(String.valueOf(claims.get(ZekaClaims.USER)),
                AuthorizationUser.class);
        } catch (Exception e) {
            log.warn("还原用户信息失败: {}", e.getMessage());
            return null;
        }
    }
}
