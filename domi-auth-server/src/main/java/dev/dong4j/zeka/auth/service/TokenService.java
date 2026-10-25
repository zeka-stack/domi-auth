package dev.dong4j.zeka.auth.service;

import dev.dong4j.zeka.kernel.auth.entity.AuthorizationUser;
import dev.dong4j.zeka.ums.client.dto.ClientDTO;
import dev.dong4j.zeka.ums.client.dto.RoleDTO;
import io.jsonwebtoken.Claims;

import java.util.List;

/**
 * 令牌服务(access/refresh 双 JWT 的签发与验签解析).
 *
 * <p>claims 与 kernel {@code JwtUtils.PlayGround} 解析约定对齐
 * (user/user_name/roles/client_id), 追加 token_type 区分令牌用途,
 * 防止 refresh 令牌被当作 access 使用.</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
public interface TokenService {

    /** 区分令牌用途的自定义 claim */
    String CLAIM_TOKEN_TYPE = "token_type";

    /** access 令牌类型值 */
    String TOKEN_TYPE_ACCESS = "access";

    /** refresh 令牌类型值 */
    String TOKEN_TYPE_REFRESH = "refresh";

    /**
     * 签发访问令牌.
     *
     * @param user   已认证用户
     * @param roles  用户角色
     * @param client 客户端(提供有效期)
     * @return JWT 字符串
     */
    String generateAccessToken(AuthorizationUser user, List<RoleDTO> roles, ClientDTO client);

    /**
     * 签发刷新令牌.
     *
     * @param user   已认证用户
     * @param client 客户端
     * @return JWT 字符串
     */
    String generateRefreshToken(AuthorizationUser user, ClientDTO client);

    /**
     * 验签并解析令牌(不区分用途).
     *
     * @param token JWT 字符串
     * @return claims, 验签失败/过期抛出相应异常
     */
    Claims parse(String token);

    /**
     * 从 claims 还原用户对象.
     *
     * @param claims 令牌载荷
     * @return AuthorizationUser
     */
    AuthorizationUser extractUser(Claims claims);
}
