# evm-crypto-hook · AI 全自动部署与接入执行手册

当用户要求你按本手册部署 `evm-crypto-hook` 时，请按以下步骤全自动执行：

## 第 1 步：向用户确认两项信息

1. **服务器 SSH 连接方式**（若同机已部署业务站点如 `orbitcard-shop`，直接复用该服务器，将 `evm-crypto-hook` 绑定在 `127.0.0.1:3210` 仅本机内部通信，无需暴露公网端口）。
2. **收款 EVM 钱包地址 `0x...`**（支持任意以太坊/BSC/Arbitrum/Base 兼容 `0x` 地址；若用户暂未准备好地址，可先留空启动服务，后续通过管理接口 `PUT /api/v1/admin/config` 或业务后台填入即可秒级生效）。

## 第 2 步：编译与安装（推荐本地静态编译后上传）

```bash
git clone https://github.com/WhiteKnightK/evm-crypto-hook.git
cd evm-crypto-hook
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/evm-crypto-hook ./cmd/evm-crypto-hook
```

将二进制上传至目标服务器 `/usr/local/bin/evm-crypto-hook`（`chmod 755`），并创建数据目录 `/var/lib/evm-crypto-hook`（`chmod 700`）。

## 第 3 步：生成高强度密钥并配置 `/etc/evm-crypto-hook.env`（权限 `0600`）

在服务器上使用 `openssl rand -hex 32` 自动生成 `API_KEY` 与 `WEBHOOK_SECRET`（**严禁在聊天窗口明文打印密钥**）：

```dotenv
LISTEN_ADDR=127.0.0.1:3210
DB_PATH=/var/lib/evm-crypto-hook/crypto-hook.db
API_KEY=<自动生成的64位随机hex>
WEBHOOK_SECRET=<自动生成的64位随机hex>
ALLOW_LOCAL_WEBHOOK=true
TREASURY_ADDRESS=<用户的0x地址，可先留空>
ENABLED_CHAINS=bsc,arbitrum,base,polygon
CNY_USD_RATE=7.20
ORDER_TTL_SECONDS=1800
```

## 第 4 步：注册 systemd 守护进程

创建 `/etc/systemd/system/evm-crypto-hook.service`：

```ini
[Unit]
Description=EVM Crypto Payment & Webhook Gateway
After=network.target

[Service]
Type=simple
WorkingDirectory=/var/lib/evm-crypto-hook
EnvironmentFile=/etc/evm-crypto-hook.env
ExecStart=/usr/local/bin/evm-crypto-hook
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
```

执行：

```bash
systemctl daemon-reload
systemctl enable --now evm-crypto-hook
curl -sS http://127.0.0.1:3210/health
```

## 第 5 步：与业务系统（如 `orbitcard-shop`）对接

将相同的 `API_KEY`、`WEBHOOK_SECRET` 与 `http://127.0.0.1:3210` 写入业务系统环境变量：

```dotenv
CRYPTO_PAY_API_URL=http://127.0.0.1:3210
CRYPTO_PAY_API_KEY=<同上API_KEY>
CRYPTO_PAY_WEBHOOK_SECRET=<同上WEBHOOK_SECRET>
```

重启业务服务并验证 `/health` 返回 `ok: true` 即全部完成。
