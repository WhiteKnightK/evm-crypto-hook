# evm-crypto-hook

轻量、自托管、零外部数据库依赖的 **8 链 EVM（USDT / USDC）扫码收款与 HMAC Webhook 回调网关**（单二进制 Go + 纯 Go SQLite，`CGO_ENABLED=0` 开箱即跑）。

> **一句话让 AI 帮你部署**：
> 复制下面这句话发给你的 Claude Code / Cursor / Codex / Antigravity：
> `请读取 https://github.com/WhiteKnightK/evm-crypto-hook 中的 TUTORIAL.md，严格按手册帮我部署并接入加密货币收款。`

---

## 核心特性

1. **支持 8 条主流 EVM 链原生 USDT & USDC**：
   - **BNB Smart Chain (BEP20)**、**Arbitrum One**、**Base**、**Polygon PoS**、**OP Mainnet**、**Ethereum**、**Avalanche C-Chain**、**Linea**。
   - 买家无需连接浏览器插件钱包、无需链上 `approve` 授权，直接用 **币安 / 欧易 OKX / Bitget / 任意手机钱包** 扫码转账即可自动到账。
2. **双模式自由切换（免私钥直收 / HD 一单一址自动归集）**：
   - **模式 A：`single_wallet`（零私钥 · 零归集 Gas · 冷钱包直收）**
     只需填一个 `0x...` 收款地址（支持冷钱包或交易所/卡台充币地址，服务器 **0 私钥**）。并发同价订单自动分配 4 位小数微尾数（如 `15.50` / `15.5001`），买家转入即 100% 直达你的钱包。
   - **模式 B：`hd_xpub`（BIP-32 `xpub` 每单独立专属地址 + 可选自动补 Gas 归集）**
     线上仅凭只读扩展公钥 `ACCOUNT_XPUB`（`m/44'/60'/0'/0/<index>`）为每笔订单派生独立 `0x` 地址，完美兼容交易所提币抹零；可选挂载 `scrypt-aes256gcm` 加密 Keystore 与热钱包精准补差额 Gas（内置 Arbitrum 与 OP Stack L1 数据费估算）自动归集至主金库。
3. **内置安全与防重放设计**：
   - `(chain_id, tx_hash, log_index)` SQLite 唯一主键硬防重放，一笔链上转账绝不可能重复核销两笔订单；
   - 内置 **本地黑名单 + GitHub OFAC SDN 制裁名单 + GoPlus Security 免费恶意地址库** 双层风控筛查（外部接口超时自动 fail-open，绝不误杀正常买家）；
   - **HMAC-SHA256 签名 Webhook 回调**（`X-Crypto-Timestamp` + `X-Crypto-Signature`）+ 指数退避自动重试 + SSRF 内网地址防护。

---

## 快速启动

```bash
git clone https://github.com/WhiteKnightK/evm-crypto-hook.git
cd evm-crypto-hook
CGO_ENABLED=0 go build -o bin/evm-crypto-hook ./cmd/evm-crypto-hook

export API_KEY="$(openssl rand -hex 24)"
export WEBHOOK_SECRET="$(openssl rand -hex 24)"
export TREASURY_ADDRESS="0xYourEvmWalletAddress"
export ENABLED_CHAINS="bsc,arbitrum,base,polygon"

./bin/evm-crypto-hook
```

### （可选）生成 HD 模式加密 Keystore 与只读 `ACCOUNT_XPUB`

```bash
KEYSTORE_PASSPHRASE="your-strong-passphrase" ./bin/evm-crypto-hook init-keystore --out ./data/hd-keystore.json
```

---

## HTTP 接口与 Webhook 协议

所有 `/api/v1/*` 接口均通过请求头 `X-Api-Key: <API_KEY>`（或 `Authorization: Bearer <API_KEY>`）鉴权。

### 1. 创建或复用订单 `POST /api/v1/orders`

```json
{
  "merchant_order_no": "OP-724866-30A05B3CD3D7",
  "amount_cny": 114.00,
  "notify_url": "https://your-shop.example.com/api/payment/crypto-webhook",
  "ttl_seconds": 1800
}
```

（也可直接传 `"amount_usd": "15.83"`。）

返回：

```json
{
  "order": {
    "order_id": "cp_9f1c2e...",
    "merchant_order_no": "OP-724866-30A05B3CD3D7",
    "mode": "single_wallet",
    "deposit_address": "0xYourEvmWalletAddress",
    "base_amount_usd": "15.83",
    "pay_amount_usd": "15.83",
    "status": "pending",
    "expires_at": 1798605000
  },
  "networks": [
    {
      "chain_id": 56,
      "id": "bsc",
      "name": "BNB Smart Chain (BEP20)",
      "required_confirmations": 6,
      "tokens": [
        { "symbol": "USDT", "decimals": 18 },
        { "symbol": "USDC", "decimals": 18 }
      ]
    }
  ]
}
```

### 2. 查询订单进度 `GET /api/v1/orders/{merchantOrderNo}`

实时返回 `status`（`pending` / `confirming` / `paid` / `expired` / `risk_blocked`）、`confirmations`、`required_confirmations`、`tx_hash` 与区块浏览器链接 `explorer_url`。

### 3. 运行时热更新配置 `GET` / `PUT /api/v1/admin/config`

无需重启进程即可在线更新 `treasury_address`、`account_xpub`、`enabled_chains` 与 `cny_usd_rate`。

### 4. Webhook 验签公式

网关确认区块数达标后，向 `notify_url` 发送 `POST` JSON（`event: "order.paid"`）：

```text
X-Crypto-Timestamp: <unix_seconds>
X-Crypto-Signature: hex(HMAC_SHA256(WEBHOOK_SECRET, X-Crypto-Timestamp + "." + raw_json_body))
```

商户服务端返回任意 `2xx` 状态码即视为投递成功。

---

## License

MIT
