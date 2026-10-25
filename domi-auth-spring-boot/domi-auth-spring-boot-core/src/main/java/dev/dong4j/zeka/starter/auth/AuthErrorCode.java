package dev.dong4j.zeka.starter.auth;

import dev.dong4j.zeka.kernel.common.assertion.LowestExceptionAssert;
import lombok.AllArgsConstructor;
import lombok.Getter;

/**
 * 认证 SDK 错误码(4720-4727, 与认证服务端 47xx 区间隔离).
 *
 * <p>4720-4723 为拦截器校验错误(两种模式通用); 4724-4727 为本地单体模式
 * (mode=local)登录/刷新端点错误.</p>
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
    CLIENT_MISMATCH(4723, "令牌来源应用不匹配"),

    /** 用户名或密码错误(本地模式登录, 不暴露账号存在性) */
    USERNAME_OR_PASSWORD_ERROR(4724, "用户名或密码错误"),

    /** 用户已被禁用(本地模式) */
    USER_DISABLED(4725, "用户已被禁用"),

    /** 刷新令牌无效(本地模式) */
    REFRESH_TOKEN_INVALID(4726, "刷新令牌无效"),

    /** 刷新令牌已过期, 需重新登录(本地模式) */
    REFRESH_TOKEN_EXPIRED(4727, "刷新令牌已过期, 请重新登录");

    /** 业务错误码 */
    private final Integer code;

    /** 错误描述 */
    private final String message;
}
