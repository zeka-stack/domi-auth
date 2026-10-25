package dev.dong4j.zeka.auth.controller;

import dev.dong4j.zeka.auth.entity.form.LoginForm;
import dev.dong4j.zeka.auth.entity.form.RefreshTokenForm;
import dev.dong4j.zeka.auth.entity.vo.CurrentUserVO;
import dev.dong4j.zeka.auth.entity.vo.TokenVO;
import dev.dong4j.zeka.auth.service.AuthService;
import dev.dong4j.zeka.kernel.auth.CurrentUser;
import dev.dong4j.zeka.starter.rest.ServletController;
import dev.dong4j.zeka.starter.rest.annotation.RestControllerWrapper;
import dev.dong4j.zeka.starter.rest.annotation.TokenRequired;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import lombok.RequiredArgsConstructor;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;

/**
 * 统一认证接口.
 *
 * <p>login/refresh-token 为公开端点(客户端凭证与用户凭证即准入条件);
 * current 受 @TokenRequired 保护(本服务覆盖的 CurrentUserService 带验签).
 * logout 为无状态: 前端丢弃令牌即完成登出.</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Tag(name = "统一认证接口")
@RequiredArgsConstructor
@RestControllerWrapper("/api/auth")
public class AuthController extends ServletController {

    /** 认证服务 */
    private final AuthService authService;

    /**
     * 账号密码登录.
     *
     * @param form 登录表单
     * @return 双令牌 + 用户信息
     */
    @Operation(summary = "登录")
    @PostMapping("/login")
    public TokenVO login(@Validated @RequestBody LoginForm form) {
        return this.authService.login(form);
    }

    /**
     * 刷新令牌(轮换返回全新令牌对).
     *
     * @param form 刷新表单
     * @return 新令牌对 + 用户信息
     */
    @Operation(summary = "刷新令牌")
    @PostMapping("/refresh-token")
    public TokenVO refresh(@Validated @RequestBody RefreshTokenForm form) {
        return this.authService.refresh(form);
    }

    /**
     * 当前登录用户信息.
     *
     * @param currentUser 当前登录用户
     * @return 当前用户视图
     */
    @Operation(summary = "当前登录用户信息")
    @TokenRequired
    @GetMapping("/current")
    public CurrentUserVO current(CurrentUser currentUser) {
        return this.authService.current(currentUser);
    }

    /**
     * 登出(无状态: 客户端丢弃令牌).
     */
    @Operation(summary = "登出")
    @TokenRequired
    @RequestMapping("/logout")
    public void logout() {
        // JWT 无黑名单; 二期接入会话存储后在此清理
    }
}
