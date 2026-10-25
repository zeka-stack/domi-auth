package dev.dong4j.zeka.starter.auth.endpoint;

import dev.dong4j.zeka.kernel.auth.entity.AuthorizationUser;
import dev.dong4j.zeka.kernel.common.util.Jsons;
import dev.dong4j.zeka.starter.auth.AuthErrorCode;
import dev.dong4j.zeka.starter.auth.callback.LoginCallbackService;
import dev.dong4j.zeka.starter.auth.callback.LogoutCallbackService;
import dev.dong4j.zeka.starter.auth.callback.RefreshTokenCallbackService;
import dev.dong4j.zeka.starter.auth.interceptor.AuthInterceptor;
import dev.dong4j.zeka.starter.auth.prop.AuthClientProperties;
import dev.dong4j.zeka.starter.auth.spi.AuthUserDetails;
import dev.dong4j.zeka.starter.auth.spi.AuthUserDetailsService;
import dev.dong4j.zeka.starter.auth.token.LocalTokenService;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.ExpiredJwtException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.PostMapping;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 本地单体模式认证端点(mode=local 时装配).
 *
 * <p>纯单体 Spring Boot 服务不部署 domi-auth / domi-ums 也能获得与中心体系
 * 完全同构的双令牌能力: 用户经 {@link AuthUserDetailsService} SPI 从业务自有
 * 用户表加载, 令牌由 {@link LocalTokenService} 本地签发(claims 与中心一致),
 * 验签走通用 {@link dev.dong4j.zeka.starter.auth.interceptor.AuthInterceptor}.
 * 登录/刷新职责链与 domi-auth 保持同一语义(统一错误码/状态校验/轮换).</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Slf4j
@RequiredArgsConstructor
public class LocalAuthEndpoint {

    /** 认证配置 */
    private final AuthClientProperties properties;

    /** 本地令牌服务 */
    private final LocalTokenService tokenService;

    /** 用户查询 SPI */
    private final AuthUserDetailsService userDetailsService;

    /** 密码编码器 */
    private final PasswordEncoder passwordEncoder;

    /** 认证回调容器 */
    private final Callbacks callbacks;

    /**
     * 本地登录: SPI 查用户 → BCrypt 比对 → 状态校验 → 本地签发双令牌.
     *
     * @param body 登录请求体(username/password)
     * @return 统一 Result JSON(结构与 domi-auth 登录响应一致)
     */
    @PostMapping(value = "/login", produces = MediaType.APPLICATION_JSON_VALUE)
    public String login(Map<String, Object> body) {
        String username = String.valueOf(body.getOrDefault("username", ""));
        String password = String.valueOf(body.getOrDefault("password", ""));

        AuthUserDetails user = this.userDetailsService.loadUserByUsername(username);
        AuthErrorCode.USERNAME_OR_PASSWORD_ERROR.notNull(user);
        AuthErrorCode.USERNAME_OR_PASSWORD_ERROR.isTrue(
            this.passwordEncoder.matches(password, user.getPassword()));
        AuthErrorCode.USER_DISABLED.isTrue(user.isEnabled());

        Map<String, Object> tokenVO = this.issueTokens(user);
        this.callbacks.login().onSuccessed(body, this.toAuthorizationUser(user));
        return Jsons.toJson(dev.dong4j.zeka.kernel.common.api.R.succeed(tokenVO));
    }

    /**
     * 本地刷新: 验签 + 用途校验 + 用户最新状态校验 → 轮换签发.
     *
     * @param body 刷新请求体(refreshToken)
     * @return 统一 Result JSON(全新令牌对)
     */
    @PostMapping(value = "/refresh-token", produces = MediaType.APPLICATION_JSON_VALUE)
    public String refreshToken(Map<String, Object> body) {
        String refreshToken = String.valueOf(body.getOrDefault("refreshToken", ""));
        Claims claims;
        try {
            claims = this.tokenService.parse(refreshToken);
        } catch (ExpiredJwtException e) {
            throw AuthErrorCode.REFRESH_TOKEN_EXPIRED.newException();
        } catch (Exception e) {
            throw AuthErrorCode.REFRESH_TOKEN_INVALID.newException();
        }
        AuthErrorCode.REFRESH_TOKEN_INVALID.isTrue("refresh".equals(
            String.valueOf(claims.get(AuthInterceptor.CLAIM_TOKEN_TYPE))));

        AuthorizationUser tokenUser = this.tokenService.extractUser(claims);
        AuthErrorCode.REFRESH_TOKEN_INVALID.notNull(tokenUser);
        AuthUserDetails user = this.userDetailsService.loadUserByUsername(tokenUser.getUsername());
        AuthErrorCode.REFRESH_TOKEN_INVALID.notNull(user);
        AuthErrorCode.USER_DISABLED.isTrue(user.isEnabled());

        Map<String, Object> tokenVO = this.issueTokens(user);
        this.callbacks.refresh().onSuccessed(user.getUsername());
        return Jsons.toJson(dev.dong4j.zeka.kernel.common.api.R.succeed(tokenVO));
    }

    /**
     * 本地登出(无状态: 触发回调即成功).
     *
     * @return 成功响应
     */
    @PostMapping(value = "/logout", produces = MediaType.APPLICATION_JSON_VALUE)
    public String logout() {
        this.callbacks.logout().onSuccessed(null);
        return Jsons.toJson(dev.dong4j.zeka.kernel.common.api.R.succeed(null));
    }

    /**
     * 签发双令牌并组装与 domi-auth TokenVO 同构的响应.
     *
     * @param user 已认证用户
     * @return TokenVO 结构 Map
     */
    private Map<String, Object> issueTokens(AuthUserDetails user) {
        AuthorizationUser authUser = this.toAuthorizationUser(user);
        String clientId = this.properties.getClientId() == null
            ? "local" : this.properties.getClientId();

        String accessToken = this.tokenService.generateAccessToken(authUser,
            user.getRoles() == null ? java.util.List.of()
                : user.getRoles().stream().map(r -> r.getRoleKey()).toList(),
            user.getRoles(), clientId, this.properties.getTokenValiditySeconds());
        String refreshToken = this.tokenService.generateRefreshToken(authUser, clientId,
            this.properties.getRefreshTokenValiditySeconds());

        Map<String, Object> tokenVO = new LinkedHashMap<>(8);
        tokenVO.put("accessToken", accessToken);
        tokenVO.put("refreshToken", refreshToken);
        tokenVO.put("tokenType", "Bearer");
        tokenVO.put("expiresIn", this.properties.getTokenValiditySeconds());
        tokenVO.put("refreshExpiresIn", this.properties.getRefreshTokenValiditySeconds());
        tokenVO.put("clientId", clientId);
        Map<String, Object> currentUser = new HashMap<>(8);
        currentUser.put("userid", user.getUserId());
        currentUser.put("username", user.getUsername());
        currentUser.put("name", user.getNickname() == null || user.getNickname().isEmpty()
            ? user.getUsername() : user.getNickname());
        currentUser.put("nickname", user.getNickname());
        currentUser.put("avatar", user.getAvatar());
        currentUser.put("email", user.getEmail());
        currentUser.put("mobile", user.getMobile());
        tokenVO.put("user", currentUser);
        return tokenVO;
    }

    /**
     * 认证回调容器(收敛构造参数, 空安全: 缺省为空实现).
     *
     * @param login  登录回调
     * @param refresh 刷新回调
     * @param logout 登出回调
     */
    public record Callbacks(LoginCallbackService login,
                            RefreshTokenCallbackService refresh,
                            LogoutCallbackService logout) {
    }

    /**
     * 转换为内核用户对象(token claims 载体).
     *
     * @param user 本地用户
     * @return AuthorizationUser
     */
    private AuthorizationUser toAuthorizationUser(AuthUserDetails user) {
        return AuthorizationUser.builder()
            .id(user.getUserId())
            .username(user.getUsername())
            .email(user.getEmail())
            .mobile(user.getMobile())
            .marked(user.getNickname())
            .build();
    }
}
