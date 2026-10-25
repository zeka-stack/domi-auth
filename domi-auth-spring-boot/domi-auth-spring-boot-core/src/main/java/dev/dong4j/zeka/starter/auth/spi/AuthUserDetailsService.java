package dev.dong4j.zeka.starter.auth.spi;

/**
 * 本地单体模式的用户查询 SPI.
 *
 * <p>zeka-stack.auth.mode=local 时必须注册本接口的实现 Bean(从业务自有
 * 用户表加载); 用户不存在返回 null, 由 SDK 统一转换为"用户名或密码错误".
 * 中心模式(central)不需要本接口.</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
public interface AuthUserDetailsService {

    /**
     * 按登录名加载用户.
     *
     * @param username 登录名
     * @return 用户载体, 不存在返回 null
     */
    AuthUserDetails loadUserByUsername(String username);
}
