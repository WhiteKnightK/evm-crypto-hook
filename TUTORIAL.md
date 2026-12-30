# evm-crypto-hook · AI 全自动部署与接入执行手册

当用户要求你按本手册部署 `evm-crypto-hook` 时，请按以下步骤全自动执行：

## 第 1 步：向用户确认两项信息

1. **服务器 SSH 连接方式**（若同机已部署业务站点如 `orbitcard-shop`，直接复用该服务器，将 `evm-crypto-hook` 绑定在 `127.0.0.1:3210` 仅本机内部通信，无需暴露公网端口）。
2. **主金库收款 EVM 地址 `0x...`**（支持任意以太坊/Base/Arbitrum/BSC 兼容 `0x` 地址，用于接收归集资金）。

## 第 2 步：编译与安装（推荐本地静态编译后上传）

```bash
git clone https://github.com/WhiteKnightK/evm-crypto-hook.git
cd evm-crypto-hook
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o bin/evm-crypto-hook ./cmd/evm-crypto-hook
```

将二进制上传至目标服务器 `/usr/local/bin/evm-crypto-hook`（`chmod 755`），并创建数据目录 `/var/lib/evm-crypto-hook`（`chmod 700`）。

## 第 3 步：初始化 HD 专属地址加密 Keystore 并配置 `/etc/evm-crypto-hook.env`（权限 `0600`）

1. 在服务器上使用 `openssl rand -hex 32` 自动生成 `API_KEY`、`WEBHOOK_SECRET` 与 `KEYSTORE_PASSPHRASE`（**严禁在聊天窗口明文打印任何密钥或口令**）。
2. 执行 `/usr/local/bin/evm-crypto-hook init-keystore --out /var/lib/evm-crypto-hook/hd-keystore.json` 生成 `scrypt-aes256gcm` 加密种子文件（`chmod 600` 并备份至 `/root/backups/`）及只读 `ACCOUNT_XPUB`。
3. 写入 `/etc/evm-crypto-hook.env`：

```dotenv
LISTEN_ADDR=127.0.0.1:3210
DB_PATH=/var/lib/evm-crypto-hook/crypto-hook.db
API_KEY=<自动生成的64位随机hex>
WEBHOOK_SECRET=<自动生成的64位随机hex>
ALLOW_LOCAL_WEBHOOK=true
TREASURY_ADDRESS=<用户的0x主金库地址>
ACCOUNT_XPUB=<init-keystore输出的xpub>
KEYSTORE_PATH=/var/lib/evm-crypto-hook/hd-keystore.json
KEYSTORE_PASSPHRASE=<自动生成的64位随机hex>
ENABLED_CHAINS=all
CNY_USD_RATE=7.15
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

确认 `/health` 返回 `"mode": "hd_xpub"`、`"keystore_loaded": true` 及自动生成的 `"hot_gas_wallet": "0x..."`。

> **提示用户充值少量 Base ETH 油费**：只需将 `/health`（或业务后台「钱包管理」）中显示的 `hot_gas_wallet` 地址告知用户，让用户在 **Base (Chain 8453)** 网络转入 `$5 ~ $10` 等值的原生 **ETH** 即可；其余 7 条 EVM 链（BSC / Arbitrum / Polygon / Optimism / Avalanche / Linea / Ethereum）无需预存任何 Gas，归集时系统自动从 Base 跨链直补目标子钱包所需原生 Gas 并回收多余残余 Gas。

## 第 5 步：与业务系统（如 `orbitcard-shop`）对接

将相同的 `API_KEY`、`WEBHOOK_SECRET` 与 `http://127.0.0.1:3210` 写入业务系统环境变量：

```dotenv
CRYPTO_PAY_API_URL=http://127.0.0.1:3210
CRYPTO_PAY_API_KEY=<同上API_KEY>
CRYPTO_PAY_WEBHOOK_SECRET=<同上WEBHOOK_SECRET>
```

重启业务服务并验证 `/health` 返回 `ok: true` 即全部完成。
