package dev.dong4j.zeka.starter.auth.callback;

/**
 * 登出回调: 内置 /logout 端点成功时触发(前端丢弃令牌前可做业务清理).
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
public interface LogoutCallbackService extends CallbackService {

    /**
     * 登出成功回调.
     *
     * @param username 登出用户名(取自令牌, 可能不可靠)
     */
    default void onSuccessed(String username) {
    }
}
