package dev.dong4j.zeka.starter.auth.endpoint;

import dev.dong4j.zeka.starter.auth.callback.LoginCallbackService;
import dev.dong4j.zeka.starter.auth.callback.LogoutCallbackService;
import dev.dong4j.zeka.starter.auth.callback.RefreshTokenCallbackService;
import dev.dong4j.zeka.starter.auth.client.AuthServerClient;
import dev.dong4j.zeka.starter.auth.client.TokenResult;
import dev.dong4j.zeka.starter.auth.prop.AuthClientProperties;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.bind.annotation.PostMapping;

import java.util.HashMap;
import java.util.Map;

/**
 * 内置认证端点(同源代理模式, 参照 fkh AuthEndpoint).
 *
 * <p>业务服务开启 endpoint-enabled 后, 前端直接调本服务的
 * POST /login /refresh-token /logout, 由本端点转发认证服务并透传响应,
 * 前端无需感知认证服务地址. 默认注入本服务 clientId(可被请求体覆盖).</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Slf4j
@RestController
@RequiredArgsConstructor
@ConditionalOnProperty(prefix = "zeka-stack.auth", name = "endpoint-enabled", havingValue = "true")
@ConditionalOnProperty(prefix = "zeka-stack.auth", name = "mode", havingValue = "central", matchIfMissing = true)
public class AuthEndpoint {

    /** 认证配置 */
    private final AuthClientProperties properties;

    /** 认证服务客户端 */
    private final AuthServerClient client;

    /** 登录回调 */
    private final LoginCallbackService loginCallback;

    /** 刷新回调 */
    private final RefreshTokenCallbackService refreshCallback;

    /** 登出回调 */
    private final LogoutCallbackService logoutCallback;

    /**
     * 登录(转发认证服务).
     *
     * @param body 登录请求体
     * @return 认证服务响应原文透传
     */
    @PostMapping("/login")
    public TokenResult login(@org.springframework.web.bind.annotation.RequestBody Map<String, Object> body) {
        Map<String, Object> payload = new HashMap<>(body);
        payload.putIfAbsent("clientId", this.properties.getClientId());
        try {
            Map<String, Object> response = this.client.parse(this.client.login(payload));
            this.rethrowIfFailed(response);
            this.loginCallback.onSuccessed(payload, null);
            return this.extractTokenResult(response);
        } catch (Exception e) {
            this.loginCallback.onFaulted(payload, (Exception) e);
            throw e;
        }
    }

    /**
     * 刷新令牌(转发认证服务).
     *
     * @param body 刷新请求体
     * @return 认证服务响应原文透传
     */
    @PostMapping("/refresh-token")
    public TokenResult refreshToken(@org.springframework.web.bind.annotation.RequestBody Map<String, Object> body) {
        Map<String, Object> response = this.client.parse(this.client.refreshToken(body));
        this.rethrowIfFailed(response);
        this.refreshCallback.onSuccessed(String.valueOf(body.getOrDefault("username", "")));
        return this.extractTokenResult(response);
    }

    /**
     * 从认证服务响应提取令牌结果(经统一响应 Advice 输出标准结构).
     *
     * @param response 认证服务响应
     * @return 令牌结果(认证服务 data 为空时返回空对象)
     */
    @SuppressWarnings("unchecked")
    private TokenResult extractTokenResult(Map<String, Object> response) {
        Map<String, Object> data = (Map<String, Object>) response.get("data");
        if (data == null) {
            return new TokenResult();
        }
        TokenResult result = new TokenResult();
        result.setAccessToken(String.valueOf(data.get("accessToken")));
        result.setRefreshToken(String.valueOf(data.get("refreshToken")));
        result.setTokenType(String.valueOf(data.getOrDefault("tokenType", "Bearer")));
        result.setExpiresIn(data.get("expiresIn") == null ? null
            : ((Number) data.get("expiresIn")).longValue());
        result.setRefreshExpiresIn(data.get("refreshExpiresIn") == null ? null
            : ((Number) data.get("refreshExpiresIn")).longValue());
        result.setClientId(String.valueOf(data.get("clientId")));
        result.setUser((Map<String, Object>) data.get("user"));
        return result;
    }

    /**
     * 认证服务业务失败时透传其错误码与消息, 保持前端语义一致.
     *
     * @param response 认证服务响应
     */
    private void rethrowIfFailed(Map<String, Object> response) {
        if (response == null || !Boolean.TRUE.equals(response.get("success"))) {
            Number code = response == null ? null : (Number) response.get("code");
            String message = response == null ? "认证服务不可用" : String.valueOf(response.get("message"));
            throw new dev.dong4j.zeka.kernel.common.exception.LowestException(
                code == null ? 4700 : code.intValue(), message);
        }
    }

    /**
     * 登出(无状态: 触发回调即返回成功, 统一响应 Advice 包装为成功 Result).
     *
     * @param request 请求(保留参数以供扩展)
     */
    @PostMapping("/logout")
    public void logout(HttpServletRequest request) {
        this.logoutCallback.onSuccessed(null);
    }
}
