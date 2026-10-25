package dev.dong4j.zeka.starter.auth;

import dev.dong4j.zeka.kernel.auth.entity.AuthorizationUser;
import dev.dong4j.zeka.starter.auth.interceptor.AuthInterceptor;
import dev.dong4j.zeka.starter.auth.token.LocalTokenService;
import io.jsonwebtoken.Claims;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

/**
 * 本地令牌签发单元测试: 与中心令牌的 claims 同构性是验签链通用的前提.
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
class LocalTokenServiceTest {

    /** 测试密钥(>= 32 字节) */
    private static final String SIGNING_KEY = "local-mode-unit-test-signing-key-0000000000";

    /** 令牌服务 */
    private final LocalTokenService tokenService = new LocalTokenService(SIGNING_KEY);

    @DisplayName("access 令牌: claims 结构与中心签发同构(token_type/client_id/user 可还原)")
    @Test
    void testAccessTokenClaims() {
        AuthorizationUser user = this.user();
        String token = this.tokenService.generateAccessToken(user, List.of("ADMIN"),
            List.of(), "my-app", 60);

        Claims claims = this.tokenService.parse(token);
        Assertions.assertEquals("access",
            String.valueOf(claims.get(AuthInterceptor.CLAIM_TOKEN_TYPE)));
        Assertions.assertEquals("admin", claims.get("user_name"));
        Assertions.assertEquals("my-app", claims.get("client_id"));
        Assertions.assertNotNull(claims.get("jti"), "access 必须带 jti 保证多次签发唯一");

        AuthorizationUser parsed = this.tokenService.extractUser(claims);
        Assertions.assertNotNull(parsed);
        Assertions.assertEquals("admin", parsed.getUsername());
    }

    @DisplayName("refresh 令牌: 类型为 refresh 且与 access 可区分")
    @Test
    void testRefreshTokenType() {
        String refresh = this.tokenService.generateRefreshToken(this.user(), "my-app", 60);
        Claims claims = this.tokenService.parse(refresh);
        Assertions.assertEquals("refresh",
            String.valueOf(claims.get(AuthInterceptor.CLAIM_TOKEN_TYPE)));
    }

    @DisplayName("两次签发 access 不同(jti 唯一性)")
    @Test
    void testUniqueness() {
        AuthorizationUser user = this.user();
        String first = this.tokenService.generateAccessToken(user, List.of(), List.of(), "app", 60);
        String second = this.tokenService.generateAccessToken(user, List.of(), List.of(), "app", 60);
        Assertions.assertNotEquals(first, second);
    }

    @DisplayName("错误密钥验签失败")
    @Test
    void testWrongKeyRejected() {
        String token = this.tokenService.generateAccessToken(this.user(), List.of(), List.of(), "app", 60);
        LocalTokenService wrongKey = new LocalTokenService("another-wrong-signing-key-0000000000000");
        Assertions.assertThrows(Exception.class, () -> wrongKey.parse(token));
    }

    /**
     * 构造测试用户.
     *
     * @return AuthorizationUser
     */
    private AuthorizationUser user() {
        return AuthorizationUser.builder().id(1L).username("admin").build();
    }
}
