package dev.dong4j.zeka.starter.auth.callback;

import dev.dong4j.zeka.kernel.auth.CurrentUser;

import java.util.Map;

/**
 * 登录回调: 内置 /login 端点成功/失败时触发.
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
public interface LoginCallbackService extends CallbackService {

    /**
     * 登录成功回调.
     *
     * @param body    原始登录请求体
     * @param user    登录用户
     */
    default void onSuccessed(Map<String, Object> body, CurrentUser user) {
    }

    /**
     * 登录失败回调.
     *
     * @param body 原始登录请求体
     * @param e    失败原因
     */
    default void onFaulted(Map<String, Object> body, Exception e) {
    }
}
