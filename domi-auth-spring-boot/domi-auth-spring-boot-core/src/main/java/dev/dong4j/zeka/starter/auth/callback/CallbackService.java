package dev.dong4j.zeka.starter.auth.callback;

/**
 * 认证回调 SPI 基接口(参照 fkh-auth-spring-boot 的 CallbackService).
 *
 * <p>业务服务实现对应回调并注册为 Spring Bean, 即可在认证关键节点注入业务逻辑,
 * SDK 默认注册空实现(@ConditionalOnMissingBean 可覆盖).</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
public interface CallbackService {
}
