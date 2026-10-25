package dev.dong4j.zeka.starter.auth.token;

import dev.dong4j.zeka.kernel.auth.entity.AuthorizationUser;
import dev.dong4j.zeka.kernel.auth.entity.ZekaClaims;
import dev.dong4j.zeka.kernel.auth.util.JwtUtils;
import dev.dong4j.zeka.kernel.common.util.Jsons;
import dev.dong4j.zeka.starter.auth.interceptor.AuthInterceptor;
import io.jsonwebtoken.Claims;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * 本地令牌签发服务(纯单体模式).
 *
 * <p>claims 结构与 domi-auth TokenServiceImpl 完全同构(user/user_name/roles/
 * client_id/authorities/jti/token_type), 因此 {@link AuthInterceptor} 的验签链
 * 对本地签发与中心签发的令牌一视同仁, 无需任何区分处理.</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Slf4j
@RequiredArgsConstructor
public class LocalTokenService {

    /** 验签密钥 */
    private final String signingKey;

    /**
     * 签发访问令牌.
     *
     * @param user           已认证用户
     * @param roleKeys       角色标识列表
     * @param roles          角色对象列表(进 claims)
     * @param clientId       客户端标识
     * @param validitySeconds 有效期(秒)
     * @return JWT 字符串
     */
    public String generateAccessToken(AuthorizationUser user, List<String> roleKeys,
                                      List<?> roles, String clientId, long validitySeconds) {
        Map<String, Object> claims = new HashMap<>(8);
        claims.put(ZekaClaims.USER_NAME, user.getUsername());
        claims.put(ZekaClaims.USER, Jsons.toJson(user));
        claims.put(ZekaClaims.ROLES, roles);
        claims.put(ZekaClaims.CLIENT_ID, clientId);
        claims.put(ZekaClaims.AUTHORITIES, roleKeys);
        claims.put(ZekaClaims.JTI, UUID.randomUUID().toString().replace("-", ""));
        claims.put(AuthInterceptor.CLAIM_TOKEN_TYPE, AuthInterceptor.TOKEN_TYPE_ACCESS);
        return JwtUtils.generateToken(claims, this.signingKey,
            new Date(System.currentTimeMillis() + validitySeconds * 1000));
    }

    /**
     * 签发刷新令牌.
     *
     * @param user           已认证用户
     * @param clientId       客户端标识
     * @param validitySeconds 有效期(秒)
     * @return JWT 字符串
     */
    public String generateRefreshToken(AuthorizationUser user, String clientId, long validitySeconds) {
        Map<String, Object> claims = new HashMap<>(4);
        claims.put(ZekaClaims.USER_NAME, user.getUsername());
        claims.put(ZekaClaims.USER, Jsons.toJson(user));
        claims.put(ZekaClaims.CLIENT_ID, clientId);
        claims.put(ZekaClaims.JTI, UUID.randomUUID().toString().replace("-", ""));
        claims.put(AuthInterceptor.CLAIM_TOKEN_TYPE, "refresh");
        return JwtUtils.generateToken(claims, this.signingKey,
            new Date(System.currentTimeMillis() + validitySeconds * 1000));
    }

    /**
     * 验签解析令牌.
     *
     * @param token JWT 字符串
     * @return claims
     */
    public Claims parse(String token) {
        return JwtUtils.getClaims(this.signingKey, token);
    }

    /**
     * 从 claims 还原用户对象.
     *
     * @param claims 令牌载荷
     * @return 用户对象, 失败返回 null
     */
    public AuthorizationUser extractUser(Claims claims) {
        try {
            return JwtUtils.MAPPER.readValue(String.valueOf(claims.get(ZekaClaims.USER)),
                AuthorizationUser.class);
        } catch (Exception e) {
            log.warn("还原用户信息失败: {}", e.getMessage());
            return null;
        }
    }
}
