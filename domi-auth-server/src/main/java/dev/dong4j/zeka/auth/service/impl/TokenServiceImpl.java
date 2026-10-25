package dev.dong4j.zeka.auth.service.impl;

import dev.dong4j.zeka.auth.config.AuthServerProperties;
import dev.dong4j.zeka.auth.service.TokenService;
import dev.dong4j.zeka.kernel.auth.entity.AuthorizationRole;
import dev.dong4j.zeka.kernel.auth.entity.AuthorizationUser;
import dev.dong4j.zeka.kernel.auth.entity.ZekaClaims;
import dev.dong4j.zeka.kernel.auth.util.JwtUtils;
import dev.dong4j.zeka.kernel.common.util.Jsons;
import dev.dong4j.zeka.ums.client.dto.ClientDTO;
import dev.dong4j.zeka.ums.client.dto.RoleDTO;
import io.jsonwebtoken.Claims;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * 令牌服务实现(HS256, 复用 kernel JwtUtils).
 *
 * <p>无状态设计: 不存 token(无黑名单/防重放), refresh 轮换依赖较短有效期;
 * 二期接入集中会话存储后可补踢下线与 refresh 防重放.</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class TokenServiceImpl implements TokenService {

    /** 认证服务配置 */
    private final AuthServerProperties properties;

    /**
     * 签发访问令牌(claims 含用户/角色/客户端标识, 有效期取客户端配置).
     *
     * @param user   已认证用户
     * @param roles  用户角色
     * @param client 客户端
     * @return JWT 字符串
     */
    @Override
    public String generateAccessToken(AuthorizationUser user, List<RoleDTO> roles, ClientDTO client) {
        Map<String, Object> claims = new HashMap<>(8);
        claims.put(ZekaClaims.USER_NAME, user.getUsername());
        claims.put(ZekaClaims.USER, Jsons.toJson(user));
        claims.put(ZekaClaims.ROLES, roles);
        claims.put(ZekaClaims.CLIENT_ID, client.getClientId());
        claims.put(ZekaClaims.AUTHORITIES,
            roles == null ? List.of() : roles.stream().map(RoleDTO::getRoleKey).toList());
        claims.put(ZekaClaims.JTI, UUID.randomUUID().toString().replace("-", ""));
        claims.put(CLAIM_TOKEN_TYPE, TOKEN_TYPE_ACCESS);

        long validity = client.getAccessTokenValidity() == null ? 7200 : client.getAccessTokenValidity();
        return JwtUtils.generateToken(claims, this.properties.getSigningKey(),
            new Date(System.currentTimeMillis() + validity * 1000));
    }

    /**
     * 签发刷新令牌(仅身份标识 + 轮换 jti).
     *
     * @param user   已认证用户
     * @param client 客户端
     * @return JWT 字符串
     */
    @Override
    public String generateRefreshToken(AuthorizationUser user, ClientDTO client) {
        Map<String, Object> claims = new HashMap<>(4);
        claims.put(ZekaClaims.USER_NAME, user.getUsername());
        claims.put(ZekaClaims.USER, Jsons.toJson(user));
        claims.put(ZekaClaims.CLIENT_ID, client.getClientId());
        claims.put(ZekaClaims.JTI, UUID.randomUUID().toString().replace("-", ""));
        claims.put(CLAIM_TOKEN_TYPE, TOKEN_TYPE_REFRESH);

        long validity = client.getRefreshTokenValidity() == null ? 10800 : client.getRefreshTokenValidity();
        return JwtUtils.generateToken(claims, this.properties.getSigningKey(),
            new Date(System.currentTimeMillis() + validity * 1000));
    }

    /**
     * 验签解析令牌.
     *
     * @param token JWT 字符串
     * @return claims
     */
    @Override
    public Claims parse(String token) {
        // 验签失败/过期由 JJWT 抛出异常, 交由全局异常处理器统一翻译
        return JwtUtils.getClaims(this.properties.getSigningKey(), token);
    }

    /**
     * 从 claims 还原用户对象.
     *
     * @param claims 令牌载荷
     * @return 用户对象, 失败返回 null
     */
    @Override
    public AuthorizationUser extractUser(Claims claims) {
        try {
            return JwtUtils.MAPPER.readValue(String.valueOf(claims.get(ZekaClaims.USER)),
                AuthorizationUser.class);
        } catch (Exception e) {
            log.warn("还原用户信息失败: {}", e.getMessage());
            return null;
        }
    }

    /**
     * 角色契约转内核角色(保留工具方法, 供后续权限校验使用).
     *
     * @param roles 角色契约列表
     * @return 内核角色列表
     */
    public static List<AuthorizationRole> toAuthorizationRoles(List<RoleDTO> roles) {
        if (roles == null) {
            return List.of();
        }
        return roles.stream()
            .map(role -> AuthorizationRole.builder()
                .id(role.getId())
                .roleName(role.getRoleName())
                .roleKey(role.getRoleKey())
                .build())
            .toList();
    }
}
