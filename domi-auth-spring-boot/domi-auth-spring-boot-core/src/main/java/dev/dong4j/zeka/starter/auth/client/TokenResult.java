package dev.dong4j.zeka.starter.auth.client;

import lombok.Data;

import java.io.Serial;
import java.io.Serializable;

/**
 * 认证服务令牌结果(内置端点透传结构, 对齐 domi-auth TokenVO).
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Data
public class TokenResult implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    /** 访问令牌 */
    private String accessToken;

    /** 刷新令牌 */
    private String refreshToken;

    /** 令牌类型 */
    private String tokenType;

    /** access 有效期(秒) */
    private Long expiresIn;

    /** refresh 有效期(秒) */
    private Long refreshExpiresIn;

    /** 客户端标识 */
    private String clientId;

    /** 用户信息 */
    private java.util.Map<String, Object> user;
}
