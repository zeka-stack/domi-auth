package dev.dong4j.zeka.starter.auth.endpoint;

import dev.dong4j.zeka.starter.auth.callback.LoginCallbackService;
import dev.dong4j.zeka.starter.auth.callback.LogoutCallbackService;
import dev.dong4j.zeka.starter.auth.callback.RefreshTokenCallbackService;
import dev.dong4j.zeka.starter.auth.client.AuthServerClient;
import dev.dong4j.zeka.starter.auth.prop.AuthClientProperties;
import jakarta.servlet.http.HttpServletRequest;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.MediaType;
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
@RequiredArgsConstructor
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
    @PostMapping(value = "/login", produces = MediaType.APPLICATION_JSON_VALUE)
    public String login(Map<String, Object> body) {
        Map<String, Object> payload = new HashMap<>(body);
        payload.putIfAbsent("clientId", this.properties.getClientId());
        try {
            String response = this.client.login(payload);
            this.loginCallback.onSuccessed(payload, null);
            return response;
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
    @PostMapping(value = "/refresh-token", produces = MediaType.APPLICATION_JSON_VALUE)
    public String refreshToken(Map<String, Object> body) {
        String response = this.client.refreshToken(body);
        this.refreshCallback.onSuccessed(String.valueOf(body.getOrDefault("username", "")));
        return response;
    }

    /**
     * 登出(无状态: 触发回调即返回成功).
     *
     * @param request 请求(取令牌用户名)
     * @return 成功响应
     */
    @PostMapping(value = "/logout", produces = MediaType.APPLICATION_JSON_VALUE)
    public String logout(HttpServletRequest request) {
        this.logoutCallback.onSuccessed(null);
        return "{\"code\":2000,\"success\":true,\"data\":null,\"message\":\"操作成功\"}";
    }
}
