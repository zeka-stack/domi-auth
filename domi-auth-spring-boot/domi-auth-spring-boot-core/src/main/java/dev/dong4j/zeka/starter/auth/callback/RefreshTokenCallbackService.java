package dev.dong4j.zeka.starter.auth.callback;

/**
 * 刷新令牌回调: 内置 /refresh-token 端点成功/失败时触发.
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
public interface RefreshTokenCallbackService extends CallbackService {

    /**
     * 刷新成功回调.
     *
     * @param username 用户名
     */
    default void onSuccessed(String username) {
    }

    /**
     * 刷新失败回调.
     *
     * @param refreshToken 原刷新令牌
     * @param e            失败原因
     */
    default void onFaulted(String refreshToken, Exception e) {
    }
}
