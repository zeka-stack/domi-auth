package dev.dong4j.zeka.auth;

import dev.dong4j.zeka.starter.launcher.ZekaStarter;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Domi Auth 统一认证服务启动入口.
 *
 * <p>无状态服务: 用户数据在 domi-ums, 登录时经 UmsClient 回调查询;
 * Token 采用 HS256 双 JWT(access+refresh), 轮换式刷新.</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@SpringBootApplication
public class DomiAuthApplication extends ZekaStarter {
}
