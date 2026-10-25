package dev.dong4j.zeka.auth.config;

import dev.dong4j.zeka.ums.client.UmsClient;
import dev.dong4j.zeka.ums.client.UmsClientProperties;
import dev.dong4j.zeka.ums.client.http.HttpUmsClient;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/**
 * 认证服务客户端装配: 用户中心 HTTP 客户端与密码编码器.
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Configuration
public class AuthClientConfiguration {

    /**
     * 用户中心客户端(默认 HTTP 实现, 业务可覆盖同类型 Bean 换 RPC).
     *
     * @param properties 认证服务配置
     * @return UmsClient
     */
    @Bean
    public UmsClient umsClient(AuthServerProperties properties) {
        UmsClientProperties clientProperties = new UmsClientProperties();
        clientProperties.setBaseUrl(properties.getUmsBaseUrl());
        clientProperties.setInternalToken(properties.getUmsInternalToken());
        clientProperties.setTimeoutMillis(properties.getUmsTimeoutMillis());
        return new HttpUmsClient(clientProperties);
    }

    /**
     * BCrypt 密码编码器(与用户中心编码算法一致).
     *
     * @return PasswordEncoder
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder();
    }
}
