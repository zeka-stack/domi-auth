package dev.dong4j.zeka.starter.auth.autoconfigure;

import dev.dong4j.zeka.kernel.autoconfigure.condition.ConditionalOnEnabled;
import dev.dong4j.zeka.kernel.common.api.BaseCodes;
import dev.dong4j.zeka.starter.auth.callback.LoginCallbackService;
import dev.dong4j.zeka.starter.auth.callback.LogoutCallbackService;
import dev.dong4j.zeka.starter.auth.callback.RefreshTokenCallbackService;
import dev.dong4j.zeka.starter.auth.client.AuthServerClient;
import dev.dong4j.zeka.starter.auth.endpoint.AuthEndpoint;
import dev.dong4j.zeka.starter.auth.endpoint.LocalAuthEndpoint;
import dev.dong4j.zeka.starter.auth.interceptor.AuthInterceptor;
import dev.dong4j.zeka.starter.auth.prop.AuthClientProperties;
import dev.dong4j.zeka.starter.auth.spi.AuthUserDetailsService;
import dev.dong4j.zeka.starter.auth.token.LocalTokenService;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * 认证 SDK 自动装配.
 *
 * <p>两种工作模式(共用同一套验签拦截链):</p>
 * <ul>
 *   <li><b>central</b>(默认): 令牌由 domi-auth 签发, 本地只验签;
 *       endpoint-enabled=true 时装配同源代理端点.</li>
 *   <li><b>local</b>(纯单体): SDK 本地签发与轮换令牌, 需提供
 *       AuthUserDetailsService SPI 与 PasswordEncoder(默认 BCrypt).</li>
 * </ul>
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
     * 认证拦截器注册(两种模式通用: local 签发的令牌与中心令牌 claims 同构).
     *
     * @param properties 认证配置
     * @return WebMvcConfigurer
     */
    @Bean
    @ConditionalOnMissingBean(name = "authInterceptorRegistrar")
    public WebMvcConfigurer authInterceptorRegistrar(AuthClientProperties properties) {
        BaseCodes.CONFIG_ERROR.notBlank(properties.getSigningKey(),
            "必须配置 zeka-stack.auth.signing-key");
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
     * 中心模式认证客户端(同源代理端点使用).
     *
     * @param properties 认证配置
     * @return AuthServerClient
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "zeka-stack.auth", name = "mode",
        havingValue = "central", matchIfMissing = true)
    public AuthServerClient authServerClient(AuthClientProperties properties) {
        return new AuthServerClient(properties);
    }

    /**
     * 中心模式同源代理端点(central + endpoint-enabled).
     *
     * @param properties      认证配置
     * @param client          认证服务客户端
     * @param loginCallback   登录回调
     * @param refreshCallback 刷新回调
     * @param logoutCallback  登出回调
     * @return AuthEndpoint
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "zeka-stack.auth", name = "endpoint-enabled", havingValue = "true")
    @ConditionalOnProperty(prefix = "zeka-stack.auth", name = "mode",
        havingValue = "central", matchIfMissing = true)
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
     * 密码编码器(local 模式比对密码; 业务可注册同类型 Bean 覆盖换算法).
     *
     * @return PasswordEncoder
     */
    @Bean
    @ConditionalOnMissingBean(PasswordEncoder.class)
    @ConditionalOnClass(BCryptPasswordEncoder.class)
    @ConditionalOnProperty(prefix = "zeka-stack.auth", name = "mode", havingValue = "local")
    public PasswordEncoder authPasswordEncoder() {
        return new BCryptPasswordEncoder();
    }

    /**
     * 本地令牌签发服务(local 模式).
     *
     * @param properties 认证配置
     * @return LocalTokenService
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "zeka-stack.auth", name = "mode", havingValue = "local")
    public LocalTokenService localTokenService(AuthClientProperties properties) {
        return new LocalTokenService(properties.getSigningKey());
    }

    /**
     * 本地模式认证回调容器(三个回调空安全兜底).
     *
     * @param loginCallback   登录回调
     * @param refreshCallback 刷新回调
     * @param logoutCallback  登出回调
     * @return 回调容器
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "zeka-stack.auth", name = "mode", havingValue = "local")
    public LocalAuthEndpoint.Callbacks localAuthCallbacks(
        ObjectProvider<LoginCallbackService> loginCallback,
        ObjectProvider<RefreshTokenCallbackService> refreshCallback,
        ObjectProvider<LogoutCallbackService> logoutCallback) {
        return new LocalAuthEndpoint.Callbacks(
            loginCallback.getIfAvailable(() -> new LoginCallbackService() {
            }),
            refreshCallback.getIfAvailable(() -> new RefreshTokenCallbackService() {
            }),
            logoutCallback.getIfAvailable(() -> new LogoutCallbackService() {
            }));
    }

    /**
     * 本地单体模式认证端点.
     *
     * @param properties         认证配置
     * @param tokenService       本地令牌服务
     * @param userDetailsService 用户查询 SPI(缺失启动失败)
     * @param passwordEncoder    密码编码器
     * @param callbacks          认证回调容器
     * @return LocalAuthEndpoint
     */
    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "zeka-stack.auth", name = "mode", havingValue = "local")
    public LocalAuthEndpoint localAuthEndpoint(AuthClientProperties properties,
                                               LocalTokenService tokenService,
                                               ObjectProvider<AuthUserDetailsService> userDetailsService,
                                               PasswordEncoder passwordEncoder,
                                               LocalAuthEndpoint.Callbacks callbacks) {
        AuthUserDetailsService detailsService = userDetailsService.getIfAvailable();
        BaseCodes.CONFIG_ERROR.notNull(detailsService,
            "zeka-stack.auth.mode=local 必须注册 AuthUserDetailsService 实现 Bean");
        return new LocalAuthEndpoint(properties, tokenService, detailsService, passwordEncoder, callbacks);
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
