package dev.dong4j.zeka.auth.service.impl;

import dev.dong4j.zeka.auth.entity.form.LoginForm;
import dev.dong4j.zeka.auth.entity.form.RefreshTokenForm;
import dev.dong4j.zeka.auth.entity.vo.CurrentUserVO;
import dev.dong4j.zeka.auth.entity.vo.TokenVO;
import dev.dong4j.zeka.auth.enums.AuthCodes;
import dev.dong4j.zeka.auth.service.AuthService;
import dev.dong4j.zeka.auth.service.TokenService;
import dev.dong4j.zeka.kernel.auth.CurrentUser;
import dev.dong4j.zeka.kernel.auth.entity.AuthorizationUser;
import dev.dong4j.zeka.kernel.auth.enums.UserType;
import dev.dong4j.zeka.kernel.common.util.EnumUtils;
import dev.dong4j.zeka.ums.client.UmsClient;
import dev.dong4j.zeka.ums.client.dto.ClientDTO;
import dev.dong4j.zeka.ums.client.dto.InternalUserDTO;
import dev.dong4j.zeka.ums.client.dto.RoleDTO;
import io.jsonwebtoken.Claims;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.util.List;

/**
 * 认证服务实现.
 *
 * <p>登录职责链参照 fkh AuthorizationManagerImpl: 客户端校验 → 用户回调查询 →
 * 密码比对(统一错误码, 不暴露账号存在性) → 状态校验 → 角色装配 → 双令牌签发.
 * 刷新为轮换式: 每次返回全新令牌对.</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AuthServiceImpl implements AuthService {

    /** 用户中心客户端 */
    private final UmsClient umsClient;

    /** 密码编码器 */
    private final PasswordEncoder passwordEncoder;

    /** 令牌服务 */
    private final TokenService tokenService;

    /**
     * 登录职责链: 客户端校验 → 用户回调查询 → 密码比对 → 状态校验 → 双令牌签发.
     *
     * @param form 登录表单
     * @return 令牌结果
     */
    @Override
    public TokenVO login(LoginForm form) {
        // 1. 客户端校验(存在 + 启用 + 授权类型)
        ClientDTO client = this.umsClient.getClient(form.getClientId());
        AuthCodes.CLIENT_INVALID.notNull(client, "客户端无效: {}", form.getClientId());
        AuthCodes.GRANT_NOT_SUPPORTED.isTrue(client.getGrantTypes().contains("password"),
            "客户端 {} 未开通 password 授权", form.getClientId());

        // 2. 用户查询与密码比对(统一错误码)
        InternalUserDTO user = this.umsClient.getByUnique(form.getUsername(), null);
        AuthCodes.USERNAME_OR_PASSWORD_ERROR.notNull(user);
        AuthCodes.USERNAME_OR_PASSWORD_ERROR.isTrue(
            this.passwordEncoder.matches(form.getPassword(), user.getPassword()));
        AuthCodes.USER_DISABLED.isTrue(Boolean.TRUE.equals(user.getStatus()));

        return this.issueTokens(user, client);
    }

    /**
     * 刷新令牌(轮换): 校验 refresh 类型与客户端, 以用户最新状态重新签发.
     *
     * @param form 刷新表单
     * @return 全新令牌对
     */
    @Override
    public TokenVO refresh(RefreshTokenForm form) {
        Claims claims;
        try {
            claims = this.tokenService.parse(form.getRefreshToken());
        } catch (io.jsonwebtoken.ExpiredJwtException e) {
            throw AuthCodes.REFRESH_TOKEN_EXPIRED.newException();
        } catch (Exception e) {
            throw AuthCodes.REFRESH_TOKEN_INVALID.newException();
        }
        // refresh 令牌不能当 access 用, 反之亦然
        AuthCodes.REFRESH_TOKEN_INVALID.isTrue(
            TokenService.TOKEN_TYPE_REFRESH.equals(String.valueOf(claims.get(TokenService.CLAIM_TOKEN_TYPE))));

        String clientId = String.valueOf(claims.get(dev.dong4j.zeka.kernel.auth.entity.ZekaClaims.CLIENT_ID));
        ClientDTO client = this.umsClient.getClient(clientId);
        AuthCodes.CLIENT_INVALID.notNull(client, "客户端无效: {}", clientId);
        AuthCodes.GRANT_NOT_SUPPORTED.isTrue(client.getGrantTypes().contains("refresh_token"));

        // 刷新时以用户中心最新状态为准(被禁用/删除的用户不能续签)
        AuthorizationUser tokenUser = this.tokenService.extractUser(claims);
        AuthCodes.REFRESH_TOKEN_INVALID.notNull(tokenUser);
        InternalUserDTO user = this.umsClient.getByUnique(tokenUser.getUsername(), null);
        AuthCodes.REFRESH_TOKEN_INVALID.notNull(user);
        AuthCodes.USER_DISABLED.isTrue(Boolean.TRUE.equals(user.getStatus()));

        return this.issueTokens(user, client);
    }

    /**
     * 查询当前用户最新资料(以用户中心为准).
     *
     * @param currentUser 当前登录用户
     * @return 当前用户视图
     */
    @Override
    public CurrentUserVO current(CurrentUser currentUser) {
        InternalUserDTO user = this.umsClient.getByUnique(currentUser.getUsername(), null);
        AuthCodes.USERNAME_OR_PASSWORD_ERROR.notNull(user);
        AuthCodes.USER_DISABLED.isTrue(Boolean.TRUE.equals(user.getStatus()));
        return CurrentUserVO.of(user, this.umsClient.getUserRoles(user.getId()));
    }

    /**
     * 签发全新令牌对(登录与刷新共用).
     *
     * @param user   用户中心用户
     * @param client 客户端
     * @return 令牌结果
     */
    private TokenVO issueTokens(InternalUserDTO user, ClientDTO client) {
        List<RoleDTO> roles = this.umsClient.getUserRoles(user.getId());
        AuthorizationUser authUser = AuthorizationUser.builder()
            .id(user.getId())
            .username(user.getUsername())
            .email(user.getEmail())
            .mobile(user.getMobile())
            .marked(user.getNickname())
            .userType(EnumUtils.of(UserType.class, t -> t.getValue().equals(user.getUserType()))
                .orElse(UserType.N_A))
            .build();

        return TokenVO.builder()
            .accessToken(this.tokenService.generateAccessToken(authUser, roles, client))
            .refreshToken(this.tokenService.generateRefreshToken(authUser, client))
            .tokenType("Bearer")
            .expiresIn(client.getAccessTokenValidity() == null ? 7200L : client.getAccessTokenValidity().longValue())
            .refreshExpiresIn(client.getRefreshTokenValidity() == null ? 10800L
                : client.getRefreshTokenValidity().longValue())
            .clientId(client.getClientId())
            .user(CurrentUserVO.of(user, roles))
            .build();
    }
}
