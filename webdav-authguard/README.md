# webdav-authguard

Traefik ForwardAuth 中间件，用于防止 WebDAV 密码爆破攻击。

## 功能特性

- **滑动窗口计数** - 基于时间窗口的失败次数统计
- **自动封禁** - 超过阈值自动封禁 IP
- **白名单** - 支持 CIDR 格式的 IP 白名单
- **受信代理** - `/fail` 端点仅接受来自受信网络的请求
- **IP 验证** - 所有 IP 参数都经过格式验证
- **内存限制** - 可配置最大跟踪 IP 数量，防止 OOM
- **持久化存储** - JSON 文件存储封禁状态，支持定时保存
- **管理 API** - 手动封禁/解封、查看状态（可独立禁用）
- **告警通知** - Webhook + Email (支持 TLS) 通知
- **请求日志** - 结构化日志记录关键操作

## 安全特性

| 特性 | 说明 |
|------|------|
| 时序攻击防护 | API Secret 使用 `crypto/subtle.ConstantTimeCompare` |
| X-Forwarded-For 安全处理 | 从右往左找第一个非受信代理 IP |
| 请求体大小限制 | API 请求限制为 1KB |
| SMTP TLS | 支持直接 TLS (端口 465) 和 STARTTLS (端口 587) |
| 内存保护 | 可配置最大跟踪 IP 数量 |
| 配置验证 | API 启用时强制要求设置 secret |
| CIDR 验证 | trusted_proxies 配置项验证 CIDR/IP 格式 |

## 快速开始

### 1. 创建配置文件

```bash
cp config.example.yml config.yml
```

编辑 `config.yml`，根据需要修改配置。

### 2. 启动服务

使用 Docker Compose：

```bash
docker compose up -d
```

或单独运行：

```bash
docker run -d \
  -v ./config.yml:/app/config.yml:ro \
  -v ./data:/data \
  -p 8080:8080 \
  ghcr.io/hacdias/webdav-authguard:latest
```

### 3. 配置 Traefik

在 WebDAV 服务上添加以下 labels：

```yaml
labels:
  - "traefik.http.routers.webdav.middlewares=authguard-check,authguard-errors"
  - "traefik.http.middlewares.authguard-check.forwardauth.address=http://authguard:8080/check"
  - "traefik.http.middlewares.authguard-check.forwardauth.trustForwardHeader=true"
  - "traefik.http.middlewares.authguard-errors.errors.status=401"
  - "traefik.http.middlewares.authguard-errors.errors.service=authguard"
  - "traefik.http.middlewares.authguard-errors.errors.query=/fail?ip={client_ip}"
```

## 配置说明

```yaml
listen: ":8080"               # 监听地址

check:
  path: "/check"              # ForwardAuth 检查路径
  trusted_headers:            # 从这些头获取真实 IP
    - "X-Forwarded-For"
    - "X-Real-IP"
  block_status: 403           # 封禁时返回的状态码
  block_message: "Access denied"  # 封禁时的错误消息

fail:
  path: "/fail"               # 记录失败的路径
  ip_param: "ip"              # IP 参数名

window:
  duration: 10m               # 滑动窗口时长
  max_failures: 5             # 窗口内最大失败次数
  max_tracked_ips: 100000     # 最大跟踪 IP 数量 (防止 OOM)

ban:
  duration: 1h                # 封禁时长

whitelist:                    # IP 白名单 (CIDR 格式) - 这些 IP 不受限制
  - 127.0.0.1/8
  - 10.0.0.0/8
  - 192.168.0.0/16

trusted_proxies:              # 受信代理网络 - 只有这些网络可以调用 /fail
  - 10.0.0.0/8
  - 172.16.0.0/12
  - 192.168.0.0/16
  - 127.0.0.0/8

store:
  type: json                  # 存储类型
  path: /data/authguard.json  # 存储路径
  autosave_interval: 30s      # 自动保存间隔

api:
  enabled: true               # 是否启用管理 API
  prefix: "/api"              # API 路径前缀
  secret: "${AUTHGUARD_SECRET}"  # API 密钥 (使用环境变量)

notify:
  webhook:
    enabled: false
    url: "https://hooks.example.com/alert"
    method: POST
    headers:
      Authorization: "Bearer token"
  email:
    enabled: false
    smtp_host: "smtp.example.com"
    smtp_port: 587
    smtp_user: "alert@example.com"
    smtp_pass: "${SMTP_PASSWORD}"
    from: "alert@example.com"
    to:
      - "admin@example.com"
    subject: "[Alert] IP Banned"
    use_tls: false       # 直接 TLS (端口 465)
    use_starttls: true   # STARTTLS (端口 587)
```

## API 端点

| 端点 | 方法 | 说明 | 认证 |
|------|------|------|------|
| `/check` | GET | ForwardAuth 检查点 | 无 |
| `/fail` | GET | 记录认证失败 | 受信网络 |
| `/health` | GET | 健康检查 | 无 |
| `/api/status` | GET | 查看封禁状态 | Bearer Token |
| `/api/stats` | GET | 统计信息 | Bearer Token |
| `/api/ban` | POST | 手动封禁 IP | Bearer Token |
| `/api/unban` | POST | 手动解封 IP | Bearer Token |

### API 示例

```bash
# 获取封禁状态
curl -H "Authorization: Bearer your-secret" http://localhost:8080/api/status

# 获取统计信息
curl -H "Authorization: Bearer your-secret" http://localhost:8080/api/stats

# 手动封禁 IP
curl -X POST -H "Authorization: Bearer your-secret" \
  -H "Content-Type: application/json" \
  -d '{"ip": "1.2.3.4", "duration": "24h"}' \
  http://localhost:8080/api/ban

# 手动解封 IP
curl -X POST -H "Authorization: Bearer your-secret" \
  -H "Content-Type: application/json" \
  -d '{"ip": "1.2.3.4"}' \
  http://localhost:8080/api/unban
```

## 架构

```
                          ┌─────────────────┐
                          │   authguard     │
                          │  (ForwardAuth)  │
                          │                 │
                          │  /check ──────► │ 检查封禁状态
                          │  /fail ───────► │ 记录失败 (仅受信网络)
                          │  /api/* ──────► │ 管理 API (需认证)
                          └─────────────────┘
                                   ▲
                                   │
Internet ──► Traefik ──► [check] ──┘
              │                        
              │ 401 响应               
              └──────────► /fail      
```

## 与 WebDAV 集成

WebDAV 配置 (`config.yml`)：

```yaml
behindProxy: true  # 重要：启用代理模式
log:
  format: json
  outputs:
    - stderr
```

Traefik 配置：

```yaml
services:
  authguard:
    # ... authguard 配置

  webdav:
    image: ghcr.io/hacdias/webdav:latest
    labels:
      - "traefik.http.routers.webdav.middlewares=authguard-check,authguard-errors"
      - "traefik.http.middlewares.authguard-check.forwardauth.address=http://authguard:8080/check"
      - "traefik.http.middlewares.authguard-errors.errors.status=401"
      - "traefik.http.middlewares.authguard-errors.errors.service=authguard"
      - "traefik.http.middlewares.authguard-errors.errors.query=/fail?ip={client_ip}"
```

## 通用应用集成

authguard 可与任意 Web 应用配合使用，实现登录保护和防暴力破解。

### 对 Web 应用的要求

| 要求 | 说明 |
|------|------|
| 代码修改 | **无需修改** - 保护逻辑在反向代理层完成 |
| SDK 集成 | **无需 SDK** - 应用正常处理认证即可 |
| 唯一要求 | 正确传递客户端真实 IP（通过 `X-Forwarded-For` 等头部） |

### 支持的反向代理

| 反向代理 | 机制 | 配置方式 |
|----------|------|----------|
| Traefik | ForwardAuth 中间件 | `forwardauth.address=http://authguard:8080/check` |
| Caddy | `forward_auth` 指令 | `forward_auth authguard:8080 { uri /check }` |
| Nginx | `auth_request` 模块 | `auth_request /check;` |
| Apache | `mod_auth_request` | `AuthRequest /check` |

### 失败记录触发方式

authguard 需要知道哪些 IP 认证失败。有以下三种触发方式：

#### 方式一：反向代理自动触发（推荐）

当应用返回 401 时，Traefik 自动调用 `/fail`：

```yaml
labels:
  - "traefik.http.middlewares.authguard-check.forwardauth.address=http://authguard:8080/check"
  - "traefik.http.middlewares.authguard-errors.errors.status=401"
  - "traefik.http.middlewares.authguard-errors.errors.service=authguard"
  - "traefik.http.middlewares.authguard-errors.errors.query=/fail?ip={client_ip}"
```

#### 方式二：应用主动触发

应用在认证失败时主动调用 `/fail`：

```bash
# 应用内部调用
curl "http://authguard:8080/fail?ip=客户端IP"
```

适用于：
- 应用可获取客户端真实 IP
- 需要更细粒度的失败控制（如区分用户名不存在/密码错误）

#### 方式三：日志解析触发

通过解析应用日志提取失败 IP，定时调用 `/fail` 或 `/api/ban`：

```bash
# 解析日志并封禁
grep "authentication failed" /var/log/app.log | \
  awk '{print $NF}' | \
  xargs -I {} curl -X POST \
    -H "Authorization: Bearer $SECRET" \
    -d '{"ip": "{}", "duration": "1h"}' \
    http://authguard:8080/api/ban
```

适用于：
- 无法修改应用代码
- 应用无法主动调用外部服务
- 已有日志分析基础设施

### 完整工作流程

```
请求 → 反向代理 → /check 端点
                      │
              ┌───────┴───────┐
              ↓               ↓
          返回 403        返回 200
         (IP 已封禁)         │
                              ↓
                          应用认证
                              │
                      ┌───────┴───────┐
                      ↓               ↓
                  认证成功         认证失败 (401)
                                      │
                                      ↓
                              调用 /fail 记录
                              (方式一/二/三)
```

### Caddy 配置示例

```caddyfile
# Caddyfile
authguard.example.com {
    forward_auth authguard:8080 {
        uri /check
        copy_headers X-Forwarded-For
    }
    
    # 应用处理认证，失败返回 401
    reverse_proxy myapp:8080
}

# authguard 服务
:8080 {
    handle /check {
        reverse_proxy authguard:8080
    }
}
```

### Nginx 配置示例

```nginx
server {
    location / {
        auth_request /check;
        auth_request_set $auth_failed $upstream_http_x_auth_failed;
        
        proxy_pass http://myapp:8080;
        
        # 认证失败时调用 /fail
        error_page 401 = @auth_failed;
    }
    
    location /check {
        internal;
        proxy_pass http://authguard:8080/check;
        proxy_pass_request_body off;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
    
    location @auth_failed {
        proxy_pass http://authguard:8080/fail?ip=$remote_addr;
    }
}
```

## 环境变量

配置文件中使用 `${ENV_VAR}` 语法引用环境变量：

```yaml
api:
  secret: "${AUTHGUARD_SECRET}"

notify:
  webhook:
    url: "${WEBHOOK_URL}"
    headers:
      Authorization: "${WEBHOOK_AUTH}"
  email:
    smtp_host: "${SMTP_HOST}"
    smtp_user: "${SMTP_USER}"
    smtp_pass: "${SMTP_PASSWORD}"
    from: "${SMTP_FROM}"
    to:
      - "${SMTP_TO}"
```

支持环境变量扩展的配置项：

| 配置项 | 说明 |
|--------|------|
| `api.secret` | API 密钥 |
| `notify.webhook.url` | Webhook URL |
| `notify.webhook.headers.*` | Webhook 请求头 |
| `notify.email.smtp_host` | SMTP 服务器地址 |
| `notify.email.smtp_user` | SMTP 用户名 |
| `notify.email.smtp_pass` | SMTP 密码 |
| `notify.email.from` | 发件人地址 |
| `notify.email.to.*` | 收件人地址 |

## 构建和开发

```bash
# 下载依赖
go mod tidy

# 构建
go build -buildvcs=false -o authguard .

# 运行
./authguard --config config.yml

# 运行测试
go test -v ./...

# 版本信息
./authguard --version
```

## 许可证

MIT License
