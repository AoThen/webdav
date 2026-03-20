#!/bin/bash
set -e

DEPLOY_DIR="${1:-./webdav-deploy}"
DOMAIN="${2:-webdav.example.com}"
EMAIL="${3:-admin@example.com}"

echo "=== WebDAV + Traefik + Fail2Ban 部署脚本 ==="
echo "部署目录: $DEPLOY_DIR"
echo "域名: $DOMAIN"
echo ""

if [ -d "$DEPLOY_DIR" ]; then
    echo "错误: 目录 $DEPLOY_DIR 已存在"
    exit 1
fi

echo "创建目录结构..."
mkdir -p "$DEPLOY_DIR"/{webdav/data,traefik/{dynamic,acme},fail2ban/{filter.d,jail.d}}

echo "下载配置文件..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

cp "$SCRIPT_DIR/docker-compose.yml" "$DEPLOY_DIR/"
cp "$SCRIPT_DIR/webdav/config.yml" "$DEPLOY_DIR/webdav/"
cp "$SCRIPT_DIR/traefik/traefik.yml" "$DEPLOY_DIR/traefik/"
cp "$SCRIPT_DIR/traefik/dynamic/security.yml" "$DEPLOY_DIR/traefik/dynamic/"
cp "$SCRIPT_DIR/fail2ban/filter.d/webdav.conf" "$DEPLOY_DIR/fail2ban/filter.d/"
cp "$SCRIPT_DIR/fail2ban/jail.d/webdav.conf" "$DEPLOY_DIR/fail2ban/jail.d/"

echo "替换域名和邮箱..."
sed -i "s/webdav\.example\.com/$DOMAIN/g" "$DEPLOY_DIR/docker-compose.yml"
sed -i "s/webdav\.example\.com/$DOMAIN/g" "$DEPLOY_DIR/traefik/dynamic/security.yml"
sed -i "s/your-email@example.com/$EMAIL/g" "$DEPLOY_DIR/traefik/traefik.yml"

echo "创建 ACME 文件..."
touch "$DEPLOY_DIR/traefik/acme/acme.json"
chmod 600 "$DEPLOY_DIR/traefik/acme/acme.json"

echo "生成 bcrypt 密码..."
read -sp "请输入 WebDAV 管理员密码: " PASSWORD
echo ""
BCRYPT_HASH=$(docker run --rm golang:alpine sh -c "go install golang.org/x/crypto/bcrypt/cmd/bcrypt@latest && bcrypt -cost 10 '$PASSWORD'" 2>/dev/null || echo "")

if [ -z "$BCRYPT_HASH" ]; then
    echo "提示: 请手动运行以下命令生成密码哈希："
    echo "  docker run --rm ghcr.io/hacdias/webdav bcrypt 'your-password'"
else
    sed -i "s|\{bcrypt\}.*|\{bcrypt\}$BCRYPT_HASH|g" "$DEPLOY_DIR/webdav/config.yml"
fi

echo ""
echo "=== 部署文件已准备就绪 ==="
echo ""
echo "下一步操作："
echo ""
echo "1. 检查配置文件:"
echo "   cd $DEPLOY_DIR && cat webdav/config.yml"
echo ""
echo "2. 启动服务:"
echo "   cd $DEPLOY_DIR && docker compose up -d"
echo ""
echo "3. 在主机上配置 Fail2Ban:"
echo "   sudo cp $DEPLOY_DIR/fail2ban/filter.d/webdav.conf /etc/fail2ban/filter.d/"
echo "   sudo cp $DEPLOY_DIR/fail2ban/jail.d/webdav.conf /etc/fail2ban/jail.d/"
echo "   sudo systemctl restart fail2ban"
echo ""
echo "4. 验证服务:"
echo "   docker compose -f $DEPLOY_DIR/docker-compose.yml ps"
echo "   sudo fail2ban-client status webdav"
echo ""
