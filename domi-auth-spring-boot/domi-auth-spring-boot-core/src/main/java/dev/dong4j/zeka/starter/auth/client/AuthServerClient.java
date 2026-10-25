package dev.dong4j.zeka.starter.auth.client;

import com.fasterxml.jackson.core.type.TypeReference;
import dev.dong4j.zeka.kernel.common.util.Jsons;
import dev.dong4j.zeka.starter.auth.AuthErrorCode;
import dev.dong4j.zeka.starter.auth.prop.AuthClientProperties;
import lombok.extern.slf4j.Slf4j;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;

/**
 * 认证服务 HTTP 客户端(内置端点代理使用).
 *
 * <p>login/refresh 透传认证服务响应原文(Result 结构), 业务错误码原样转出;
 * 通信失败抛 TOKEN_INVALID 语义异常.</p>
 *
 * @author dong4j
 * @version 1.0.0
 * @email "mailto:dong4j@gmail.com"
 * @since 1.0.0
 */
@Slf4j
public class AuthServerClient {

    /** 认证配置 */
    private final AuthClientProperties properties;

    /** HTTP 客户端 */
    private final HttpClient httpClient;

    /**
     * 构造客户端.
     *
     * @param properties 认证配置
     */
    public AuthServerClient(AuthClientProperties properties) {
        this.properties = properties;
        this.httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .build();
    }

    /**
     * 登录(代理 domi-auth /api/auth/login).
     *
     * @param body 登录请求体
     * @return 认证服务原始响应(JSON 字符串)
     */
    public String login(Map<String, Object> body) {
        return this.post("/api/auth/login", body);
    }

    /**
     * 刷新令牌(代理 domi-auth /api/auth/refresh-token).
     *
     * @param body 刷新请求体
     * @return 认证服务原始响应(JSON 字符串)
     */
    public String refreshToken(Map<String, Object> body) {
        return this.post("/api/auth/refresh-token", body);
    }

    /**
     * 执行 POST 并返回响应原文.
     *
     * @param path 请求路径
     * @param body 请求体
     * @return 响应 JSON 字符串
     */
    private String post(String path, Map<String, Object> body) {
        try {
            HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(this.properties.getAuthServerUrl() + path))
                .timeout(Duration.ofSeconds(10))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(Jsons.toJson(body)))
                .build();
            HttpResponse<String> response =
                this.httpClient.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() != 200) {
                log.error("调用认证服务失败: {} -> {}", request.uri(), response.statusCode());
                throw AuthErrorCode.TOKEN_INVALID.newException("认证服务不可用");
            }
            return response.body();
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            log.error("调用认证服务异常: {}", e.getMessage());
            throw AuthErrorCode.TOKEN_INVALID.newException("认证服务不可用");
        }
    }

    /**
     * 解析响应为简单结构(测试与扩展用).
     *
     * @param json 响应原文
     * @return Map 结构
     */
    public Map<String, Object> parse(String json) {
        try {
            return Jsons.getInstance().readValue(json, new TypeReference<HashMap<String, Object>>() {
            });
        } catch (Exception e) {
            return new HashMap<>(0);
        }
    }
}
