# Traefik + WebDAV + Fail2Ban 部署指南

本文档介绍如何使用 Traefik 反向代理部署 WebDAV 服务，并通过 Fail2Ban 防止密码爆破攻击。

## 架构概述

```
                    ┌─────────────────────────────────────────┐
                    │              主机系统                    │
                    │  ┌─────────────────────────────────┐    │
                    │  │          Fail2Ban               │    │
                    │  │  (监控日志 → 封禁IP)             │    │
                    │  └─────────────────────────────────┘    │
                    │                  ↑ 监控                  │
                    │                  │                       │
Internet ──────────►│  ┌─────────────────────────────────┐    │
                    │  │          Traefik                 │    │
                    │  │  (HTTPS/TLS终结)                 │──┐ │
                    │  └─────────────────────────────────┘  │ │
                    │                  │                     │ │
                    │                  ▼                     │ │
                    │  ┌─────────────────────────────────┐  │ │
                    │  │          WebDAV                  │◄─┘ │
                    │  │  (behindProxy: true)             │    │
                    │  │  日志 → journald                 │    │
                    │  └─────────────────────────────────┘    │
                    └─────────────────────────────────────────┘
```

## 目录结构

```
webdav-deploy/
├── docker-compose.yml
├── webdav/
│   ├── config.yml
│   └── data/
├── traefik/
│   ├── traefik.yml
│   ├── dynamic/
│   │   └── security.yml
│   └── acme/
└── fail2ban/
    ├── filter.d/
    │   └── webdav.conf
    └── jail.d/
        └── webdav.conf
```

## 快速开始

### 1. 创建目录结构

```bash
mkdir -p webdav-deploy/{webdav/data,traefik/{dynamic,acme},fail2ban/{filter.d,jail.d}}
cd webdav-deploy
```

### 2. 复制配置文件

将下方的配置文件复制到对应位置。

### 3. 启动服务

```bash
docker compose up -d
```

### 4. 配置 Fail2Ban

在主机上安装并配置 Fail2Ban：

```bash
# Debian/Ubuntu
sudo apt install fail2ban

# RHEL/CentOS
sudo dnf install fail2ban

# 复制配置文件
sudo cp fail2ban/filter.d/webdav.conf /etc/fail2ban/filter.d/
sudo cp fail2ban/jail.d/webdav.conf /etc/fail2ban/jail.d/

# 重启服务
sudo systemctl restart fail2ban
sudo systemctl enable fail2ban
```

### 5. 验证部署

```bash
# 检查服务状态
docker compose ps

# 检查 Fail2Ban 状态
sudo fail2ban-client status webdav

# 查看日志
docker compose logs -f webdav
journalctl -u docker -f | grep webdav
```

## 配置文件详解

### WebDAV 配置

**文件路径:** `webdav/config.yml`

关键配置说明：

| 配置项 | 值 | 说明 |
|--------|-----|------|
| `behindProxy` | `true` | 必须设置，让 WebDAV 从 `X-Forwarded-For` 获取真实客户端IP |
| `log.format` | `json` | JSON格式便于 Fail2Ban 解析 |
| `log.outputs` | `["stderr"]` | 输出到 stderr，Docker journald 可捕获 |

### Traefik 配置

**文件路径:** `traefik/traefik.yml`

关键点：
- 启用 `accessLog` 记录访问日志
- 配置 `forwardedHeaders` 传递真实IP
- 使用 Let's Encrypt 自动获取 TLS 证书

### Fail2Ban 配置

**过滤器:** `fail2ban/filter.d/webdav.conf`

匹配规则：
- `invalid password` - 密码错误
- `invalid username` - 用户名不存在

**Jail 配置:** `fail2ban/jail.d/webdav.conf`

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `maxretry` | 5 | 最大尝试次数 |
| `findtime` | 10m | 检测时间窗口 |
| `bantime` | 1h | 封禁时长 |

## 安全建议

### 1. 强密码策略

使用 bcrypt 加密密码：

```bash
docker exec -it webdav webdav bcrypt "your-strong-password"
```

在 `config.yml` 中使用：
```yaml
users:
  - username: admin
    password: "{bcrypt}$2a$10$..."
```

### 2. 限制用户权限

```yaml
users:
  - username: readonly
    password: "xxx"
    permissions: R        # 只读
    directory: /data/pub  # 限定目录
```

### 3. 使用规则控制访问

```yaml
users:
  - username: backup
    password: "xxx"
    permissions: CR       # 创建和读取，不能删除
    rules:
      - path: /critical/
        permissions: R    # 敏感目录只读
```

### 4. 证书安全

- 使用强密码保护私钥
- 定期更新证书
- 启用 HSTS（在 Traefik 中配置）

## 故障排查

### 问题 1: Fail2Ban 不生效

```bash
# 检查日志是否正确输出
journalctl -u docker CONTAINER_NAME=webdav -n 50

# 测试过滤器
sudo fail2ban-regex /var/log/syslog /etc/fail2ban/filter.d/webdav.conf

# 检查 jail 状态
sudo fail2ban-client status
sudo fail2ban-client status webdav
```

### 问题 2: WebDAV 显示错误 IP

确保以下配置正确：

1. WebDAV `config.yml` 中 `behindProxy: true`
2. Traefik 正确传递 `X-Forwarded-For` 头

### 问题 3: COPY/MOVE 操作失败

这是反向代理常见问题，需要重写 `Destination` 头。

Traefik 动态配置中已处理（见 `traefik/dynamic/security.yml`）。

### 问题 4: 无法连接

```bash
# 检查端口
docker compose ps

# 检查网络
docker network ls
docker network inspect webdav-deploy_default

# 检查 Traefik 路由
docker exec -it traefik traefik healthcheck
```

## 进阶配置

### 多用户隔离

```yaml
users:
  - username: user1
    password: "{bcrypt}..."
    directory: /data/user1
    permissions: CRUD

  - username: user2
    password: "{bcrypt}..."
    directory: /data/user2
    permissions: CRUD
```

### 环境变量管理密码

```yaml
users:
  - username: "{env}WEBDAV_USER"
    password: "{env}WEBDAV_PASS"
```

```bash
# docker-compose.yml 中
environment:
  - WEBDAV_USER=admin
  - WEBDAV_PASS=secret
```

### 与外部认证集成

如果使用 Traefik ForwardAuth（如 Authentik、Authelia）：

```yaml
# webdav/config.yml
noPassword: true
users:
  - username: "{env}REMOTE_USER"
```

Traefik 配置：
```yaml
# traefik/dynamic/security.yml
http:
  middlewares:
    auth:
      forwardAuth:
        address: http://authentik:9000/outpost.goauthentik.io/auth/traefik
        authResponseHeaders:
          - X-authentik-username
```

## 维护命令

```bash
# 重启服务
docker compose restart webdav

# 查看日志
docker compose logs -f webdav

# 更新镜像
docker compose pull webdav
docker compose up -d webdav

# 手动解封 IP
sudo fail2ban-client set webdav unbanip 1.2.3.4

# 查看 Fail2Ban 日志
sudo tail -f /var/log/fail2ban.log
```

## 参考链接

- [WebDAV 官方文档](https://github.com/hacdias/webdav)
- [Traefik 文档](https://doc.traefik.io/traefik/)
- [Fail2Ban 文档](https://fail2ban.readthedocs.io/)
