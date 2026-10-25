package dev.dong4j.zeka.auth.entity.form;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.io.Serial;
import java.io.Serializable;

/**
 * 登录表单(password 授权模式).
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
@Schema(description = "登录表单")
public class LoginForm implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    /** 登录名(用户名/手机号/邮箱) */
    @Schema(description = "登录名(用户名/手机号/邮箱)")
    @NotBlank(message = "登录名不能为空")
    private String username;

    /** 密码(明文经 HTTPS 传输, 服务端与 BCrypt 哈希比对) */
    @Schema(description = "密码")
    @NotBlank(message = "密码不能为空")
    @Size(max = 64, message = "密码最长 64 个字符")
    private String password;

    /** 客户端标识(必填, 决定 Token 有效期与授权类型) */
    @Schema(description = "客户端标识")
    @NotBlank(message = "客户端标识不能为空")
    private String clientId;
}
