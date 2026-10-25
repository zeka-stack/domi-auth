package dev.dong4j.zeka.auth.config;

import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.stereotype.Component;

/**
 * 认证服务配置.
 *
 * <p>signing-key 是全体系信任根: 本服务签发, 各业务服务(domi-auth-spring-boot-starter)
 * 以同值验签. 生产环境必须通过环境变量注入并纳入密钥管理.</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Data
@Component
@ConfigurationProperties(prefix = AuthServerProperties.PREFIX)
public class AuthServerProperties {

    /** 配置前缀 */
    public static final String PREFIX = "zeka-stack.auth-server";

    /** 开发默认签名密钥(HS256 >= 32 字节), 仅本地使用 */
    public static final String DEFAULT_SIGNING_KEY = "zeka-auth-server-default-sign-key-000000";

    /** JWT 签名密钥 */
    private String signingKey = DEFAULT_SIGNING_KEY;

    /** 用户中心基础地址 */
    private String umsBaseUrl = "http://localhost:8082";

    /** 用户中心内部令牌 */
    private String umsInternalToken = "domi-ums-default-internal-token";

    /** 用户中心调用超时(毫秒) */
    private int umsTimeoutMillis = 5000;
}
