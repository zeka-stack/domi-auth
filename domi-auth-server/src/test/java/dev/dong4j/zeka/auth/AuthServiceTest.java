package dev.dong4j.zeka.auth;

import dev.dong4j.zeka.auth.entity.form.LoginForm;
import dev.dong4j.zeka.auth.entity.form.RefreshTokenForm;
import dev.dong4j.zeka.auth.entity.vo.TokenVO;
import dev.dong4j.zeka.auth.service.AuthService;
import dev.dong4j.zeka.kernel.common.exception.LowestException;
import dev.dong4j.zeka.kernel.test.ZekaTest;
import jakarta.annotation.Resource;
import lombok.extern.slf4j.Slf4j;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.test.context.TestPropertySource;

/**
 * 认证服务集成测试(依赖本机 8082 的 domi-ums 真实运行).
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Slf4j
@ZekaTest
@TestPropertySource(locations = "classpath:application-junit.yml")
class AuthServiceTest {

    @Resource
    private AuthService authService;

    @DisplayName("admin 登录成功: 返回双令牌与用户信息")
    @Test
    void testLoginSuccess() {
        TokenVO tokenVO = this.authService.login(LoginForm.builder()
            .username("admin").password("admin123").clientId("dashboard").build());

        Assertions.assertNotNull(tokenVO.getAccessToken());
        Assertions.assertNotNull(tokenVO.getRefreshToken());
        Assertions.assertNotEquals(tokenVO.getAccessToken(), tokenVO.getRefreshToken());
        Assertions.assertEquals("Bearer", tokenVO.getTokenType());
        Assertions.assertNotNull(tokenVO.getUser());
        Assertions.assertEquals("admin", tokenVO.getUser().getUsername());
        Assertions.assertTrue(tokenVO.getUser().getRoleKeys().contains("ADMIN"));
    }

    @DisplayName("密码错误返回统一错误码 4702")
    @Test
    void testWrongPassword() {
        LowestException exception = Assertions.assertThrows(LowestException.class,
            () -> this.authService.login(LoginForm.builder()
                .username("admin").password("wrong-pass").clientId("dashboard").build()));
        Assertions.assertEquals(4702, exception.getResultCode().getCode());
    }

    @DisplayName("无效客户端返回 4700")
    @Test
    void testInvalidClient() {
        LowestException exception = Assertions.assertThrows(LowestException.class,
            () -> this.authService.login(LoginForm.builder()
                .username("admin").password("admin123").clientId("no-such-client").build()));
        Assertions.assertEquals(4700, exception.getResultCode().getCode());
    }

    @DisplayName("refresh 轮换成功且 access 不能当 refresh 用")
    @Test
    void testRefreshRotation() {
        TokenVO first = this.authService.login(LoginForm.builder()
            .username("admin").password("admin123").clientId("dashboard").build());

        TokenVO second = this.authService.refresh(RefreshTokenForm.builder()
            .refreshToken(first.getRefreshToken()).build());
        Assertions.assertNotEquals(first.getAccessToken(), second.getAccessToken());
        Assertions.assertNotEquals(first.getRefreshToken(), second.getRefreshToken());
        Assertions.assertNotNull(second.getUser());

        // access 令牌不能作为 refresh 使用(用途校验)
        LowestException misuse = Assertions.assertThrows(LowestException.class,
            () -> this.authService.refresh(RefreshTokenForm.builder()
                .refreshToken(first.getAccessToken()).build()));
        Assertions.assertEquals(4704, misuse.getResultCode().getCode());
    }

    @DisplayName("伪造令牌被拒")
    @Test
    void testForgedToken() {
        LowestException exception = Assertions.assertThrows(LowestException.class,
            () -> this.authService.refresh(RefreshTokenForm.builder()
                .refreshToken("fake.token.value").build()));
        Assertions.assertEquals(4704, exception.getResultCode().getCode());
    }
}
