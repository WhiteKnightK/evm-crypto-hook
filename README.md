# evm-crypto-hook

轻量、自托管、零外部数据库依赖的 **8 链 EVM（USDT / USDC）免连钱包专属地址多链累计扫码收款、单 Base 热钱包自动跨链补 Gas 归集与 HMAC Webhook 回调网关**（单二进制 Go + 纯 Go SQLite，`CGO_ENABLED=0` 开箱即跑）。

> **一句话让 AI 帮你部署**：
> 复制下面这句话发给你的 Claude Code / Cursor / Codex / Antigravity：
> `请读取 https://github.com/WhiteKnightK/evm-crypto-hook 中的 TUTORIAL.md，严格按手册帮我部署并接入加密货币收款。`

---

## 核心特性

1. **8 条主流 EVM 链原生 USDT & USDC 全自动并发扫描**：
   - **Base**、**Arbitrum One**、**BNB Smart Chain (BEP20)**、**Polygon PoS**、**OP Mainnet**、**Avalanche C-Chain**、**Linea**、**Ethereum**。
   - 同时支持 **Web3 钱包连接器一键支付**（`submit-tx` 即时回执验真）与 **任意交易所/手机钱包扫码或复制地址转账**（`Multicall3` 批量余额探针 + 自适应 `Transfer` 日志回溯 + `anc:` 余额锚定兜底）。
2. **HD 专属地址多链分笔合并累计 & 结算充足性校验（`hd_xpub` 推荐模式）**：
   - 通过 BIP-32 只读扩展公钥 `ACCOUNT_XPUB`（`m/44'/60'/0'/0/<index>`）为每笔订单派生独立 `0x` 收款地址，**无需 4 位小数防撞尾数**。
   - **任意金额、跨多链多笔自动合并累计**：买家即使被交易所扣了提币手续费，或者在 BSC 转一笔 USDT、又在 Base / Arbitrum 补转一笔 USDC，系统均会逐笔扫描入库并实时汇总 `confirmed_total_usd`。
   - **结算/归集时统一校验金额够不够**（`POST /api/v1/orders/{merchantOrderNo}/confirm`）：
     - **少付（`underpaid`）**：已有分笔资金永久挂账不作废，精准返回还差多少 `shortfall_usd` 提示买家继续补转；
     - **足额或多付（`paid` / `paid_overpaid`）**：立即核销订单并推送签名 Webhook，同时精确计算并记录多付金额 `overpaid_usd`，方便前端提示买家联系管理员退差；
     - **单链 Base 热钱包全链自动跨链补 Gas 归集**：只需在 **Base (Chain 8453)** 网络向补 Gas 热钱包转入少量原生 ETH（无需在 BSC / Polygon / Arbitrum / OP / Avalanche / Linea / Ethereum 分别准备 Gas），系统归集时会自动用 Base ETH 跨链直补目标子钱包所需原生 Gas、完成稳定币归集并自动回收多余残余 Gas；当 Base 热钱包缺 ETH 时自动推送 `hot_gas.low` 签名告警。
3. **内置安全与防重放设计**：
   - `(chain_id, tx_hash, log_index)` SQLite 唯一约束硬防重放；
   - 内置 **本地黑名单 + OFAC SDN 制裁名单 + GoPlus Security 恶意地址库** 风控筛查（外部接口超时自动 fail-open，绝不误杀正常买家）；
   - **HMAC-SHA256 签名 Webhook 回调**（`X-Crypto-Timestamp` + `X-Crypto-Signature`）+ 指数退避自动重试 + SSRF 内网地址防护。

---

## 快速启动（推荐 HD 一单一址多链累计模式）

```bash
git clone https://github.com/WhiteKnightK/evm-crypto-hook.git
cd evm-crypto-hook
CGO_ENABLED=0 go build -o bin/evm-crypto-hook ./cmd/evm-crypto-hook

export KEYSTORE_PASSPHRASE="$(openssl rand -hex 24)"
./bin/evm-crypto-hook init-keystore --out ./data/hd-keystore.json
# 将输出的 ACCOUNT_XPUB=... 填入环境变量：

export API_KEY="$(openssl rand -hex 24)"
export WEBHOOK_SECRET="$(openssl rand -hex 24)"
export TREASURY_ADDRESS="0xYourEvmWalletAddress"
export ACCOUNT_XPUB="xpub6..."
export KEYSTORE_PATH="./data/hd-keystore.json"
export ENABLED_CHAINS="all"

./bin/evm-crypto-hook
```

---

## HTTP 接口与 Webhook 协议

所有 `/api/v1/*` 接口均通过请求头 `X-Api-Key: <API_KEY>`（或 `Authorization: Bearer <API_KEY>`）鉴权。

- `POST /api/v1/orders`：幂等创建或获取订单，返回专属 `deposit_address`、2 位小数 `base_amount_usd` 与 8 条链官方代币合约配置。
- `GET /api/v1/orders/{merchantOrderNo}?scan=1|force`：查询实时状态与多链分笔存款数组 `deposits`（传 `scan=1` 自动 8s 节流全链 Multicall3 探测，传 `scan=force` 立即强制扫描）。
- `POST /api/v1/orders/{merchantOrderNo}/submit-tx`：接收前端钱包连接器发出的 `{ "chain_id": 8453, "tx_hash": "0x..." }` 即时回执验真并累计入账。
- `POST /api/v1/orders/{merchantOrderNo}/confirm`：强制扫描全部启用链并执行结算/归集充足性校验，返回 `settlement.outcome`（`paid` / `paid_overpaid` / `underpaid` / `confirming` / `awaiting_transfer`）、`shortfall_usd` 与 `overpaid_usd`。
- `GET` / `PUT /api/v1/admin/config`：在线热更新收款金库地址、`account_xpub`、启用链与汇率。
- `GET /api/v1/admin/wallet/overview`：管理端钱包全景（主金库实时余额、Base 归集热钱包与 8 链实时原生 Gas、HD 子钱包未归集/已归集/多付统计及最近入账归集流水）。
- `POST /api/v1/admin/wallet/scan-live` & `GET /api/v1/admin/wallet/children/{derivationIndex}/balances`：并发 Multicall3 实扫全部或单个 HD 子钱包在 8 条链上的真实稳定币与 Gas 余额并自动对账入库。
- `POST /api/v1/admin/sweep` & `POST /api/v1/admin/wallet/reclaim-gas`：手动立即触发全链自动归集，或一键回收闲置子钱包残留原生 Gas 回热钱包。
- `POST /api/v1/admin/deposits/{depositID}/retry-sweep` & `POST /api/v1/admin/deposits/{depositID}/risk-action`：归集失败重试、少付滞留资金强制归集（`force: true`）以及风控拦截资金人工放行/冻结。

### Webhook 验签公式

网关结算达标后，向 `notify_url` 发送 `POST` JSON（`event: "order.paid"`，含 `paid_amount_usd`、`overpaid_usd` 与 `deposits` 明细）：

```text
X-Crypto-Timestamp: <unix_seconds>
X-Crypto-Signature: hex(HMAC_SHA256(WEBHOOK_SECRET, X-Crypto-Timestamp + "." + raw_json_body))
```

---

## License

MIT
