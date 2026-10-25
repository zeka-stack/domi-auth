package dev.dong4j.zeka.starter.auth.spi;

import dev.dong4j.zeka.kernel.auth.entity.AuthorizationRole;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.io.Serial;
import java.io.Serializable;
import java.util.List;

/**
 * 本地单体模式的用户载体(业务服务通过 SPI 提供).
 *
 * <p>password 为 BCrypt 哈希(与默认 PasswordEncoder 配套); roles 使用 kernel
 * {@link AuthorizationRole}, 序列化结构与 domi-ums 的 RoleDTO 字段一致,
 * 保证本地签发与中心签发的 token claims 完全同构.</p>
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
public class AuthUserDetails implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    /** 用户 ID */
    private Long userId;

    /** 用户名(登录名) */
    private String username;

    /** 密码(BCrypt 哈希) */
    private String password;

    /** 昵称 */
    private String nickname;

    /** 邮箱 */
    private String email;

    /** 手机号 */
    private String mobile;

    /** 头像 */
    private String avatar;

    /** 状态: true-启用 */
    private boolean enabled;

    /** 角色(空列表表示无角色) */
    private List<AuthorizationRole> roles;
}
