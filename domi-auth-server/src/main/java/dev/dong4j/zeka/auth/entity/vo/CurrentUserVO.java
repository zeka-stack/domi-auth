package dev.dong4j.zeka.auth.entity.vo;

import dev.dong4j.zeka.ums.client.dto.InternalUserDTO;
import dev.dong4j.zeka.ums.client.dto.RoleDTO;
import io.swagger.v3.oas.annotations.media.Schema;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.io.Serial;
import java.io.Serializable;
import java.util.List;

/**
 * 当前用户视图(字段命名对齐 ant-design-pro currentUser 约定).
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
@Schema(description = "当前登录用户信息")
public class CurrentUserVO implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    /** 用户 ID */
    @Schema(description = "用户ID")
    private Long userid;

    /** 用户名 */
    @Schema(description = "用户名")
    private String username;

    /** 展示名(昵称优先) */
    @Schema(description = "展示名")
    private String name;

    /** 昵称 */
    @Schema(description = "昵称")
    private String nickname;

    /** 头像 */
    @Schema(description = "头像地址")
    private String avatar;

    /** 邮箱 */
    @Schema(description = "邮箱")
    private String email;

    /** 手机号 */
    @Schema(description = "手机号")
    private String mobile;

    /** 用户类型(kernel UserType value) */
    @Schema(description = "用户类型")
    private Integer userType;

    /** 角色标识列表(前端权限控制用) */
    @Schema(description = "角色标识列表")
    private List<String> roleKeys;

    /**
     * 由内部用户视图构造.
     *
     * @param user 内部用户视图
     * @param roles 角色列表
     * @return 当前用户视图
     */
    public static CurrentUserVO of(InternalUserDTO user, List<RoleDTO> roles) {
        return CurrentUserVO.builder()
            .userid(user.getId())
            .username(user.getUsername())
            .nickname(user.getNickname())
            .name(user.getNickname() == null || user.getNickname().isEmpty()
                ? user.getUsername() : user.getNickname())
            .avatar(user.getAvatar())
            .email(user.getEmail())
            .mobile(user.getMobile())
            .userType(user.getUserType())
            .roleKeys(roles == null ? List.of()
                : roles.stream().map(RoleDTO::getRoleKey).toList())
            .build();
    }
}
