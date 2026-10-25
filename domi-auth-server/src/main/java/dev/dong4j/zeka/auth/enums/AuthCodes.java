package dev.dong4j.zeka.auth.enums;

import dev.dong4j.zeka.kernel.common.assertion.LowestExceptionAssert;
import lombok.AllArgsConstructor;
import lombok.Getter;

/**
 * 认证服务业务错误码(47xx).
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Getter
@AllArgsConstructor
public enum AuthCodes implements LowestExceptionAssert {
    /** 客户端不存在或已禁用 */
    CLIENT_INVALID(4700, "客户端无效或已禁用"),

    /** 客户端未开通该授权类型 */
    GRANT_NOT_SUPPORTED(4701, "客户端不支持该授权类型"),

    /** 用户名或密码错误(不暴露账号存在性) */
    USERNAME_OR_PASSWORD_ERROR(4702, "用户名或密码错误"),

    /** 用户已被禁用 */
    USER_DISABLED(4703, "用户已被禁用"),

    /** refresh token 无效(类型错误/验签失败/用户已变更) */
    REFRESH_TOKEN_INVALID(4704, "刷新令牌无效"),

    /** refresh token 已过期, 需重新登录 */
    REFRESH_TOKEN_EXPIRED(4705, "刷新令牌已过期, 请重新登录");

    /** 业务错误码 */
    private final Integer code;

    /** 错误描述 */
    private final String message;
}
