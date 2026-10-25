package dev.dong4j.zeka.auth.config;

import dev.dong4j.zeka.auth.service.TokenService;
import dev.dong4j.zeka.kernel.auth.CurrentUser;
import dev.dong4j.zeka.starter.rest.support.CurrentUserService;
import io.jsonwebtoken.Claims;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * 认证服务自身的当前用户解析配置.
 *
 * <p>框架默认 CurrentUserService 只做无签名解析; 本服务持有签名密钥,
 * 覆盖为带验签解析, 使 /api/auth/current 的 @TokenRequired 校验安全可信.
 * 业务服务的同款能力由 domi-auth-spring-boot-starter 的 AuthInterceptor 提供.</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Slf4j
@Configuration
public class AuthCurrentUserConfiguration {

    /**
     * 覆盖默认 CurrentUserService(带验签).
     *
     * @param tokenService 令牌服务
     * @return CurrentUserService
     */
    @Bean
    public CurrentUserService currentUserService(TokenService tokenService) {
        return new CurrentUserService() {
            @Override
            public CurrentUser getCurrentUser(String token) {
                try {
                    Claims claims = tokenService.parse(token);
                    // 仅接受 access 令牌
                    if (!TokenService.TOKEN_TYPE_ACCESS.equals(
                        String.valueOf(claims.get(TokenService.CLAIM_TOKEN_TYPE)))) {
                        return null;
                    }
                    return tokenService.extractUser(claims);
                } catch (Exception e) {
                    log.debug("Token 解析失败: {}", e.getMessage());
                    return null;
                }
            }
        };
    }
}
