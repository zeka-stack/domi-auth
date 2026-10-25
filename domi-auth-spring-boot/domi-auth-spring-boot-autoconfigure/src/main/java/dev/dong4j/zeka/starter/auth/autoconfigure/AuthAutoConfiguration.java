package dev.dong4j.zeka.starter.auth.autoconfigure;

import dev.dong4j.zeka.kernel.autoconfigure.condition.ConditionalOnEnabled;
import dev.dong4j.zeka.starter.auth.callback.LoginCallbackService;
import dev.dong4j.zeka.starter.auth.callback.LogoutCallbackService;
import dev.dong4j.zeka.starter.auth.callback.RefreshTokenCallbackService;
import dev.dong4j.zeka.starter.auth.client.AuthServerClient;
import dev.dong4j.zeka.starter.auth.endpoint.AuthEndpoint;
import dev.dong4j.zeka.starter.auth.interceptor.AuthInterceptor;
import dev.dong4j.zeka.starter.auth.prop.AuthClientProperties;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * 认证 SDK 自动装配.
 *
 * <p>注册 AuthInterceptor(拦 /** , 放行 ignore-url 与内置端点), 可选启用
 * 内置 /login /refresh-token /logout 同源代理端点(endpoint-enabled=true).
 * signing-key 缺失时启动失败(快速暴露配置问题).</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@AutoConfiguration
@EnableConfigurationProperties(AuthClientProperties.class)
@ConditionalOnEnabled(value = "auth")
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
public class AuthAutoConfiguration {

    /**
     * 认证拦截器注册(放行清单 = 配置 ignore-url + 内置端点).
     *
     * @param properties 认证配置
     * @return WebMvcConfigurer
     */
    @Bean
    @ConditionalOnMissingBean(name = "authInterceptorRegistrar")
    public WebMvcConfigurer authInterceptorRegistrar(AuthClientProperties properties) {
        dev.dong4j.zeka.kernel.common.api.BaseCodes.CONFIG_ERROR.notBlank(
            properties.getSigningKey(), "必须配置 zeka-stack.auth.signing-key");
        return new WebMvcConfigurer() {
            @Override
            public void addInterceptors(InterceptorRegistry registry) {
                Set<String> exclude = new LinkedHashSet<>(properties.getIgnoreUrl());
                exclude.add("/login");
                exclude.add("/refresh-token");
                exclude.add("/logout");
                exclude.add("/error");
                registry.addInterceptor(new AuthInterceptor(properties))
                    .addPathPatterns("/**")
                    .excludePathPatterns(exclude.toArray(new String[0]));
            }
        };
    }

    /**
     * 认证服务客户端(内置端点用).
     *
     * @param properties 认证配置
     * @return AuthServerClient
     */
    @Bean
    @ConditionalOnMissingBean
    public AuthServerClient authServerClient(AuthClientProperties properties) {
        return new AuthServerClient(properties);
    }

    /**
     * 内置认证端点(endpoint-enabled 时生效).
     *
     * @param properties     认证配置
     * @param client         认证服务客户端
     * @param loginCallback  登录回调
     * @param refreshCallback 刷新回调
     * @param logoutCallback 登出回调
     * @return AuthEndpoint
     */
    @Bean
    @ConditionalOnMissingBean
    @org.springframework.boot.autoconfigure.condition.ConditionalOnProperty(
        prefix = "zeka-stack.auth", name = "endpoint-enabled", havingValue = "true")
    public AuthEndpoint authEndpoint(AuthClientProperties properties,
                                     AuthServerClient client,
                                     ObjectProvider<LoginCallbackService> loginCallback,
                                     ObjectProvider<RefreshTokenCallbackService> refreshCallback,
                                     ObjectProvider<LogoutCallbackService> logoutCallback) {
        return new AuthEndpoint(properties, client,
            loginCallback.getIfAvailable(() -> new LoginCallbackService() {
            }),
            refreshCallback.getIfAvailable(() -> new RefreshTokenCallbackService() {
            }),
            logoutCallback.getIfAvailable(() -> new LogoutCallbackService() {
            }));
    }

    /**
     * 登录回调默认空实现.
     *
     * @return LoginCallbackService
     */
    @Bean
    @ConditionalOnMissingBean
    public LoginCallbackService loginCallbackService() {
        return new LoginCallbackService() {
        };
    }

    /**
     * 刷新回调默认空实现.
     *
     * @return RefreshTokenCallbackService
     */
    @Bean
    @ConditionalOnMissingBean
    public RefreshTokenCallbackService refreshTokenCallbackService() {
        return new RefreshTokenCallbackService() {
        };
    }

    /**
     * 登出回调默认空实现.
     *
     * @return LogoutCallbackService
     */
    @Bean
    @ConditionalOnMissingBean
    public LogoutCallbackService logoutCallbackService() {
        return new LogoutCallbackService() {
        };
    }
}
