package dev.dong4j.zeka.auth.entity.vo;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.io.Serial;
import java.io.Serializable;

/**
 * 登录/刷新结果(双令牌).
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
@Schema(description = "令牌结果")
public class TokenVO implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    /** 访问令牌 */
    @Schema(description = "访问令牌(JWT)")
    private String accessToken;

    /** 刷新令牌 */
    @Schema(description = "刷新令牌(JWT)")
    private String refreshToken;

    /** 令牌类型 */
    @Schema(description = "令牌类型", example = "Bearer")
    private String tokenType;

    /** access 有效期(秒) */
    @Schema(description = "访问令牌有效期(秒)")
    private Long expiresIn;

    /** refresh 有效期(秒) */
    @Schema(description = "刷新令牌有效期(秒)")
    private Long refreshExpiresIn;

    /** 客户端标识 */
    @Schema(description = "客户端标识")
    private String clientId;

    /** 当前用户信息 */
    @Schema(description = "当前用户")
    private CurrentUserVO user;
}
