package dev.dong4j.zeka.auth.service;

import dev.dong4j.zeka.auth.entity.form.LoginForm;
import dev.dong4j.zeka.auth.entity.form.RefreshTokenForm;
import dev.dong4j.zeka.auth.entity.vo.CurrentUserVO;
import dev.dong4j.zeka.auth.entity.vo.TokenVO;
import dev.dong4j.zeka.kernel.auth.CurrentUser;

/**
 * 认证服务: 登录/刷新/当前用户.
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
public interface AuthService {

    /**
     * 账号密码登录(password 授权), 成功签发双令牌.
     *
     * @param form 登录表单
     * @return 令牌结果
     */
    TokenVO login(LoginForm form);

    /**
     * 刷新令牌(轮换: 返回全新的 access+refresh 对).
     *
     * @param form 刷新表单
     * @return 新的令牌结果
     */
    TokenVO refresh(RefreshTokenForm form);

    /**
     * 查询当前登录用户最新资料(以用户中心为准).
     *
     * @param currentUser 当前登录用户(拦截器注入)
     * @return 当前用户视图
     */
    CurrentUserVO current(CurrentUser currentUser);
}
