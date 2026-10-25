package dev.dong4j.zeka.starter.auth.prop;

import dev.dong4j.zeka.kernel.common.constant.ConfigKey;
import lombok.Data;
import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * 业务服务认证接入配置.
 *
 * <p>signing-key 必须与认证服务(domi-auth)一致; ignore-url 为本服务放行清单,
 * 与 cubo-security 组件的动态放行名单在装配时合并.</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Data
@ConfigurationProperties(prefix = AuthClientProperties.PREFIX)
public class AuthClientProperties {

    /** 配置前缀 */
    public static final String PREFIX = ConfigKey.PREFIX + "auth";

    /** 工作模式: central(默认, 令牌由 domi-auth 签发) / local(纯单体, SDK 本地签发, 需提供 AuthUserDetailsService) */
    private Mode mode = Mode.CENTRAL;

    /** JWT 验签密钥(central: 与 domi-auth 一致; local: 本服务自签自验) */
    private String signingKey;

    /** 本服务放行路径(Ant 风格, 登录/刷新/登出端点自动放行) */
    private Set<String> ignoreUrl = new LinkedHashSet<>();

    /** 本服务客户端标识(配置后校验 Token 的 client_id 一致性, 空则跳过校验) */
    private String clientId;

    /** 认证服务地址(central 模式内置端点代理目标) */
    private String authServerUrl = "http://localhost:8081";

    /** 是否启用内置认证端点(central: 同源代理; local 模式恒启用) */
    private boolean endpointEnabled = false;

    /** local 模式 access token 有效期(秒) */
    private long tokenValiditySeconds = 7200;

    /** local 模式 refresh token 有效期(秒) */
    private long refreshTokenValiditySeconds = 10800;

    /**
     * 工作模式.
     */
    public enum Mode {
        /** 中心模式: 令牌由 domi-auth 签发, 本服务只验签 */
        CENTRAL,

        /** 本地单体模式: SDK 本地签发与轮换令牌, 用户经 AuthUserDetailsService SPI 查询 */
        LOCAL
    }
}
