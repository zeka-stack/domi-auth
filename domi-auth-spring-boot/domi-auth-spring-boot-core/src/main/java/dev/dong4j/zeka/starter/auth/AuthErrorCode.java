package dev.dong4j.zeka.starter.auth;

import dev.dong4j.zeka.kernel.common.assertion.LowestExceptionAssert;
import lombok.AllArgsConstructor;
import lombok.Getter;

/**
 * 认证 SDK 错误码(4720-4739, 与认证服务端 47xx 区间隔离).
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Getter
@AllArgsConstructor
public enum AuthErrorCode implements LowestExceptionAssert {
    /** 未携带令牌 */
    TOKEN_MISSING(4720, "未登录"),

    /** 令牌无效(验签失败/格式错误/用途错误) */
    TOKEN_INVALID(4721, "登录状态无效"),

    /** 令牌已过期 */
    TOKEN_EXPIRED(4722, "登录已过期, 请重新登录"),

    /** 令牌客户端与本服务不匹配 */
    CLIENT_MISMATCH(4723, "令牌来源应用不匹配");

    /** 业务错误码 */
    private final Integer code;

    /** 错误描述 */
    private final String message;
}
