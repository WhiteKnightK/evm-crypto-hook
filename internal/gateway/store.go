package gateway

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WhiteKnightK/evm-crypto-hook/internal/hdwallet"
	"github.com/ethereum/go-ethereum/common"
	"github.com/shopspring/decimal"
	_ "modernc.org/sqlite"
)

type DepositMode string

const (
	ModeUnconfigured DepositMode = "unconfigured"
	ModeSingleWallet DepositMode = "single_wallet"
	ModeHDXPub       DepositMode = "hd_xpub"
)

type RuntimeConfig struct {
	TreasuryAddress string  `json:"treasury_address"`
	AccountXPub     string  `json:"account_xpub"`
	EnabledChains   string  `json:"enabled_chains"`
	CnyUsdRate      float64 `json:"cny_usd_rate"`
	OrderTTLSeconds int     `json:"order_ttl_seconds"`
}

type CryptoOrder struct {
	OrderID               string  `json:"order_id"`
	MerchantOrderNo       string  `json:"merchant_order_no"`
	Mode                  string  `json:"mode"`
	DerivationIndex       int     `json:"derivation_index"`
	DepositAddress        string  `json:"deposit_address"`
	BaseAmountUSD         string  `json:"base_amount_usd"`
	PayAmountUSD          string  `json:"pay_amount_usd"`
	AmountCNY             float64 `json:"amount_cny,omitempty"`
	NotifyURL             string  `json:"notify_url"`
	Status                string  `json:"status"`
	DetectedChainID       int64   `json:"detected_chain_id,omitempty"`
	DetectedNetwork       string  `json:"detected_network,omitempty"`
	DetectedToken         string  `json:"detected_token,omitempty"`
	TxHash                string  `json:"tx_hash,omitempty"`
	LogIndex              int     `json:"log_index,omitempty"`
	FromAddress           string  `json:"from_address,omitempty"`
	PaidAmountUSD         string  `json:"paid_amount_usd,omitempty"`
	Confirmations         uint64  `json:"confirmations"`
	RequiredConfirmations uint64  `json:"required_confirmations"`
	ExplorerURL           string  `json:"explorer_url,omitempty"`
	WebhookDelivered      bool    `json:"webhook_delivered"`
	WebhookAttempts       int     `json:"webhook_attempts"`
	SweepStatus           string  `json:"sweep_status,omitempty"`
	SweepTxHash           string  `json:"sweep_tx_hash,omitempty"`
	GasTopupAttempts      int     `json:"gas_topup_attempts,omitempty"`
	ExpiresAt             int64   `json:"expires_at"`
	PaidAt                int64   `json:"paid_at,omitempty"`
	CreatedAt             int64   `json:"created_at"`
	UpdatedAt             int64   `json:"updated_at"`
}

type Store struct {
	db *sql.DB
	mu sync.Mutex
}

// 【功能】初始化 SQLite 数据库连接与全部订单、防重放及游标表结构
func OpenStore(dbPath string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(dbPath), 0o700); err != nil {
		return nil, err
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)

	schema := `
	CREATE TABLE IF NOT EXISTS runtime_config (
		key TEXT PRIMARY KEY,
		value TEXT NOT NULL,
		updated_at INTEGER NOT NULL
	);
	CREATE TABLE IF NOT EXISTS crypto_orders (
		order_id TEXT PRIMARY KEY,
		merchant_order_no TEXT NOT NULL UNIQUE,
		mode TEXT NOT NULL,
		derivation_index INTEGER NOT NULL DEFAULT -1,
		deposit_address TEXT NOT NULL,
		base_amount_usd TEXT NOT NULL,
		pay_amount_usd TEXT NOT NULL,
		amount_cny REAL NOT NULL DEFAULT 0,
		notify_url TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'pending',
		detected_chain_id INTEGER NOT NULL DEFAULT 0,
		detected_network TEXT NOT NULL DEFAULT '',
		detected_token TEXT NOT NULL DEFAULT '',
		tx_hash TEXT NOT NULL DEFAULT '',
		log_index INTEGER NOT NULL DEFAULT 0,
		from_address TEXT NOT NULL DEFAULT '',
		paid_amount_usd TEXT NOT NULL DEFAULT '',
		confirmations INTEGER NOT NULL DEFAULT 0,
		required_confirmations INTEGER NOT NULL DEFAULT 0,
		explorer_url TEXT NOT NULL DEFAULT '',
		webhook_delivered INTEGER NOT NULL DEFAULT 0,
		webhook_attempts INTEGER NOT NULL DEFAULT 0,
		next_webhook_at INTEGER NOT NULL DEFAULT 0,
		sweep_status TEXT NOT NULL DEFAULT '',
		sweep_tx_hash TEXT NOT NULL DEFAULT '',
		gas_topup_attempts INTEGER NOT NULL DEFAULT 0,
		expires_at INTEGER NOT NULL,
		paid_at INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);
	CREATE INDEX IF NOT EXISTS idx_crypto_orders_status ON crypto_orders(status, expires_at);
	CREATE INDEX IF NOT EXISTS idx_crypto_orders_addr ON crypto_orders(deposit_address, status);

	CREATE TABLE IF NOT EXISTS seen_transfers (
		chain_id INTEGER NOT NULL,
		tx_hash TEXT NOT NULL,
		log_index INTEGER NOT NULL,
		order_id TEXT NOT NULL,
		amount_usd TEXT NOT NULL,
		created_at INTEGER NOT NULL,
		PRIMARY KEY (chain_id, tx_hash, log_index)
	);

	CREATE TABLE IF NOT EXISTS chain_cursors (
		chain_id INTEGER PRIMARY KEY,
		last_block INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	);
	`
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, err
	}

	s := &Store{db: db}
	if err := s.seedDefaultsFromEnv(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// 【功能】关闭底层 SQLite 数据库连接
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// 【功能】首次启动时从环境变量将初始收款配置写入 SQLite（不覆盖已保存的后台配置）
func (s *Store) seedDefaultsFromEnv() error {
	defaults := map[string]string{
		"treasury_address":  strings.TrimSpace(os.Getenv("TREASURY_ADDRESS")),
		"account_xpub":      strings.TrimSpace(os.Getenv("ACCOUNT_XPUB")),
		"enabled_chains":    firstNonEmptyStr(os.Getenv("ENABLED_CHAINS"), "bsc,arbitrum,base,polygon"),
		"cny_usd_rate":      firstNonEmptyStr(os.Getenv("CNY_USD_RATE"), "7.20"),
		"order_ttl_seconds": firstNonEmptyStr(os.Getenv("ORDER_TTL_SECONDS"), "1800"),
	}
	now := time.Now().Unix()
	for k, v := range defaults {
		if v == "" {
			continue
		}
		if _, err := s.db.Exec(
			`INSERT INTO runtime_config (key, value, updated_at) VALUES (?, ?, ?)
			 ON CONFLICT(key) DO NOTHING`,
			k, v, now,
		); err != nil {
			return err
		}
	}
	return nil
}

// 【功能】读取当前生效的运行时配置
func (s *Store) GetRuntimeConfig() RuntimeConfig {
	cfg := RuntimeConfig{
		EnabledChains:   "bsc,arbitrum,base,polygon",
		CnyUsdRate:      7.20,
		OrderTTLSeconds: 1800,
	}
	rows, err := s.db.Query(`SELECT key, value FROM runtime_config`)
	if err != nil {
		return cfg
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			continue
		}
		switch k {
		case "treasury_address":
			cfg.TreasuryAddress = strings.TrimSpace(v)
		case "account_xpub":
			cfg.AccountXPub = strings.TrimSpace(v)
		case "enabled_chains":
			if strings.TrimSpace(v) != "" {
				cfg.EnabledChains = strings.TrimSpace(v)
			}
		case "cny_usd_rate":
			if f, err := strconv.ParseFloat(v, 64); err == nil && f > 0.5 && f < 100 {
				cfg.CnyUsdRate = f
			}
		case "order_ttl_seconds":
			if n, err := strconv.Atoi(v); err == nil && n >= 300 && n <= 86400 {
				cfg.OrderTTLSeconds = n
			}
		}
	}
	return cfg
}

// 【功能】校验并热更新运行时配置（支持单钱包模式与 HD xpub 派生模式实时切换）
func (s *Store) UpdateRuntimeConfig(patch RuntimeConfig) (RuntimeConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	treasury := strings.TrimSpace(patch.TreasuryAddress)
	if treasury != "" {
		if !common.IsHexAddress(treasury) || common.HexToAddress(treasury) == (common.Address{}) {
			return RuntimeConfig{}, errors.New("invalid EVM treasury_address (must be 0x... 42 chars)")
		}
		treasury = common.HexToAddress(treasury).Hex()
	}

	xpub := strings.TrimSpace(patch.AccountXPub)
	if xpub != "" {
		parsed, err := hdwallet.ParseExtendedKey(xpub)
		if err != nil || parsed.IsPrivate() {
			return RuntimeConfig{}, errors.New("invalid account_xpub (must be BIP-32 public xpub, never xprv)")
		}
	}

	chains := strings.TrimSpace(patch.EnabledChains)
	if chains == "" {
		chains = "bsc,arbitrum,base,polygon"
	}
	if len(ResolveActiveChains(chains)) == 0 {
		return RuntimeConfig{}, errors.New("enabled_chains matched no supported EVM chains")
	}

	rate := patch.CnyUsdRate
	if rate <= 0.5 || rate >= 100 {
		rate = 7.20
	}
	ttl := patch.OrderTTLSeconds
	if ttl < 300 || ttl > 86400 {
		ttl = 1800
	}

	now := time.Now().Unix()
	pairs := map[string]string{
		"treasury_address":  treasury,
		"account_xpub":      xpub,
		"enabled_chains":    chains,
		"cny_usd_rate":      strconv.FormatFloat(rate, 'f', 4, 64),
		"order_ttl_seconds": strconv.Itoa(ttl),
	}
	for k, v := range pairs {
		if _, err := s.db.Exec(
			`INSERT INTO runtime_config (key, value, updated_at) VALUES (?, ?, ?)
			 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
			k, v, now,
		); err != nil {
			return RuntimeConfig{}, err
		}
	}
	return s.GetRuntimeConfig(), nil
}

// 【功能】判定当前生效的收款地址模式
func ResolveMode(cfg RuntimeConfig) DepositMode {
	if cfg.AccountXPub != "" {
		if k, err := hdwallet.ParseExtendedKey(cfg.AccountXPub); err == nil && !k.IsPrivate() {
			return ModeHDXPub
		}
	}
	if cfg.TreasuryAddress != "" && common.IsHexAddress(cfg.TreasuryAddress) && common.HexToAddress(cfg.TreasuryAddress) != (common.Address{}) {
		return ModeSingleWallet
	}
	return ModeUnconfigured
}

type CreateOrderInput struct {
	MerchantOrderNo string
	AmountUSD       decimal.Decimal
	AmountCNY       float64
	NotifyURL       string
	TTLSeconds      int
}

// 【功能】幂等创建或复用待支付加密订单（自动分配 HD 专属子地址或单地址 4 位小数防撞尾数）
func (s *Store) CreateOrGetOrder(in CreateOrderInput) (CryptoOrder, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().Unix()
	_, _ = s.db.Exec(
		`UPDATE crypto_orders SET status = 'expired', updated_at = ?
		 WHERE status = 'pending' AND expires_at <= ?`,
		now, now,
	)

	if existing, ok := s.getOrderByMerchantNoLocked(in.MerchantOrderNo); ok {
		if existing.Status == "paid" || existing.Status == "confirming" || (existing.Status == "pending" && existing.ExpiresAt > now) {
			return existing, nil
		}
		_, _ = s.db.Exec(`DELETE FROM crypto_orders WHERE merchant_order_no = ? AND status IN ('expired')`, in.MerchantOrderNo)
	}

	cfg := s.GetRuntimeConfig()
	mode := ResolveMode(cfg)
	if mode == ModeUnconfigured {
		return CryptoOrder{}, errors.New("crypto gateway has no treasury_address or account_xpub configured")
	}

	baseUSD := in.AmountUSD.Round(2)
	if baseUSD.LessThan(decimal.NewFromFloat(0.10)) {
		return CryptoOrder{}, errors.New("amount_usd must be at least 0.10")
	}

	ttl := in.TTLSeconds
	if ttl < 300 || ttl > 86400 {
		ttl = cfg.OrderTTLSeconds
	}
	expiresAt := now + int64(ttl)

	var (
		derivationIdx = -1
		depositAddr   string
		payUSD        decimal.Decimal
	)

	if mode == ModeHDXPub {
		acctPub, err := hdwallet.ParseExtendedKey(cfg.AccountXPub)
		if err != nil {
			return CryptoOrder{}, err
		}
		var maxIdx sql.NullInt64
		_ = s.db.QueryRow(`SELECT MAX(derivation_index) FROM crypto_orders WHERE derivation_index >= 0`).Scan(&maxIdx)
		nextIdx := 0
		if maxIdx.Valid {
			nextIdx = int(maxIdx.Int64) + 1
		}
		child, err := acctPub.DeriveChild(uint32(nextIdx))
		if err != nil {
			return CryptoOrder{}, err
		}
		addr, err := child.Address()
		if err != nil {
			return CryptoOrder{}, err
		}
		derivationIdx = nextIdx
		depositAddr = addr.Hex()
		payUSD = baseUSD
	} else {
		depositAddr = common.HexToAddress(cfg.TreasuryAddress).Hex()
		allocated, err := s.allocateUniqueAmountLocked(depositAddr, baseUSD, now)
		if err != nil {
			return CryptoOrder{}, err
		}
		payUSD = allocated
	}

	randBytes := make([]byte, 8)
	_, _ = rand.Read(randBytes)
	orderID := "cp_" + hex.EncodeToString(randBytes)

	payStr := formatCleanUSD(payUSD)
	baseStr := baseUSD.StringFixed(2)
	sweepStatus := ""
	if mode == ModeHDXPub && cfg.TreasuryAddress != "" {
		sweepStatus = "awaiting_deposit"
	}

	_, err := s.db.Exec(
		`INSERT INTO crypto_orders (
			order_id, merchant_order_no, mode, derivation_index, deposit_address,
			base_amount_usd, pay_amount_usd, amount_cny, notify_url, status,
			sweep_status, expires_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)`,
		orderID, in.MerchantOrderNo, string(mode), derivationIdx, depositAddr,
		baseStr, payStr, in.AmountCNY, in.NotifyURL,
		sweepStatus, expiresAt, now, now,
	)
	if err != nil {
		return CryptoOrder{}, err
	}
	ord, _ := s.getOrderByMerchantNoLocked(in.MerchantOrderNo)
	return ord, nil
}

// 【功能】在单收款地址模式下为并发待支付订单分配唯一 4 位小数金额（防撞单）
func (s *Store) allocateUniqueAmountLocked(depositAddr string, baseUSD decimal.Decimal, now int64) (decimal.Decimal, error) {
	rows, err := s.db.Query(
		`SELECT pay_amount_usd FROM crypto_orders
		 WHERE LOWER(deposit_address) = LOWER(?) AND status IN ('pending', 'confirming') AND expires_at > ?`,
		depositAddr, now,
	)
	if err != nil {
		return decimal.Zero, err
	}
	defer rows.Close()

	used := make(map[string]struct{})
	for rows.Next() {
		var amt string
		if err := rows.Scan(&amt); err == nil {
			if d, err := decimal.NewFromString(amt); err == nil {
				used[d.StringFixed(4)] = struct{}{}
			}
		}
	}

	step := decimal.RequireFromString("0.0001")
	for offset := 0; offset < 500; offset++ {
		candidate := baseUSD.Add(step.Mul(decimal.NewFromInt(int64(offset))))
		key := candidate.StringFixed(4)
		if _, busy := used[key]; !busy {
			return candidate, nil
		}
	}
	return decimal.Zero, errors.New("too many concurrent pending orders at identical USD price; retry shortly")
}

// 【功能】按商户订单号查询加密订单详情
func (s *Store) GetOrderByMerchantNo(merchantOrderNo string) (CryptoOrder, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	_, _ = s.db.Exec(
		`UPDATE crypto_orders SET status = 'expired', updated_at = ?
		 WHERE merchant_order_no = ? AND status = 'pending' AND expires_at <= ?`,
		now, merchantOrderNo, now,
	)
	return s.getOrderByMerchantNoLocked(merchantOrderNo)
}

// 【功能】内部无锁读取单笔订单行
func (s *Store) getOrderByMerchantNoLocked(merchantOrderNo string) (CryptoOrder, bool) {
	row := s.db.QueryRow(
		`SELECT order_id, merchant_order_no, mode, derivation_index, deposit_address,
		        base_amount_usd, pay_amount_usd, amount_cny, notify_url, status,
		        detected_chain_id, detected_network, detected_token, tx_hash, log_index,
		        from_address, paid_amount_usd, confirmations, required_confirmations,
		        explorer_url, webhook_delivered, webhook_attempts, sweep_status,
		        sweep_tx_hash, gas_topup_attempts, expires_at, paid_at, created_at, updated_at
		 FROM crypto_orders WHERE merchant_order_no = ?`,
		merchantOrderNo,
	)
	return scanOrderRow(row)
}

// 【功能】列出所有当前需要链上监听的活跃订单（含刚过期 30 分钟内的宽限单防慢块漏单）
func (s *Store) ListWatchableOrders() ([]CryptoOrder, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := time.Now().Unix() - 1800
	rows, err := s.db.Query(
		`SELECT order_id, merchant_order_no, mode, derivation_index, deposit_address,
		        base_amount_usd, pay_amount_usd, amount_cny, notify_url, status,
		        detected_chain_id, detected_network, detected_token, tx_hash, log_index,
		        from_address, paid_amount_usd, confirmations, required_confirmations,
		        explorer_url, webhook_delivered, webhook_attempts, sweep_status,
		        sweep_tx_hash, gas_topup_attempts, expires_at, paid_at, created_at, updated_at
		 FROM crypto_orders
		 WHERE status IN ('pending', 'confirming')
		    OR (status = 'expired' AND mode = 'hd_xpub' AND expires_at >= ?)`,
		cutoff,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []CryptoOrder
	for rows.Next() {
		if ord, ok := scanOrderRows(rows); ok {
			list = append(list, ord)
		}
	}
	return list, nil
}

type TransferObservation struct {
	ChainID               int64
	Network               string
	TokenSymbol           string
	TxHash                string
	LogIndex              int
	BlockNumber           uint64
	Confirmations         uint64
	RequiredConfirmations uint64
	ExplorerURL           string
	FromAddress           string
	ToAddress             string
	AmountUSD             decimal.Decimal
	RiskBlocked           bool
	RiskReason            string
}

// 【功能】原子匹配链上转账日志到待支付订单并记录交易哈希防重放
func (s *Store) MatchAndRecordTransfer(obs TransferObservation) (CryptoOrder, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	normTx := strings.ToLower(strings.TrimSpace(obs.TxHash))
	var existingOrderID string
	err := s.db.QueryRow(
		`SELECT order_id FROM seen_transfers WHERE chain_id = ? AND tx_hash = ? AND log_index = ?`,
		obs.ChainID, normTx, obs.LogIndex,
	).Scan(&existingOrderID)
	if err == nil && existingOrderID != "" {
		return s.updateConfirmationForOrderLocked(existingOrderID, obs.Confirmations, obs.RequiredConfirmations)
	}

	cutoff := time.Now().Unix() - 1800
	rows, err := s.db.Query(
		`SELECT order_id, merchant_order_no, mode, derivation_index, deposit_address,
		        base_amount_usd, pay_amount_usd, amount_cny, notify_url, status,
		        detected_chain_id, detected_network, detected_token, tx_hash, log_index,
		        from_address, paid_amount_usd, confirmations, required_confirmations,
		        explorer_url, webhook_delivered, webhook_attempts, sweep_status,
		        sweep_tx_hash, gas_topup_attempts, expires_at, paid_at, created_at, updated_at
		 FROM crypto_orders
		 WHERE LOWER(deposit_address) = LOWER(?)
		   AND (status = 'pending' OR (status = 'expired' AND mode = 'hd_xpub' AND expires_at >= ?))
		 ORDER BY created_at DESC`,
		obs.ToAddress, cutoff,
	)
	if err != nil {
		return CryptoOrder{}, false, err
	}
	var candidates []CryptoOrder
	for rows.Next() {
		if ord, ok := scanOrderRows(rows); ok {
			candidates = append(candidates, ord)
		}
	}
	_ = rows.Close()

	var matched *CryptoOrder
	for i := range candidates {
		c := &candidates[i]
		payTarget, err := decimal.NewFromString(c.PayAmountUSD)
		if err != nil {
			continue
		}
		if c.Mode == string(ModeHDXPub) {
			if obs.AmountUSD.Add(decimal.RequireFromString("0.01")).GreaterThanOrEqual(payTarget) {
				matched = c
				break
			}
		} else {
			diff := obs.AmountUSD.Sub(payTarget).Abs()
			if diff.LessThanOrEqual(decimal.RequireFromString("0.00005")) {
				matched = c
				break
			}
		}
	}
	if matched == nil {
		return CryptoOrder{}, false, nil
	}

	now := time.Now().Unix()
	if _, err := s.db.Exec(
		`INSERT INTO seen_transfers (chain_id, tx_hash, log_index, order_id, amount_usd, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		obs.ChainID, normTx, obs.LogIndex, matched.OrderID, formatCleanUSD(obs.AmountUSD), now,
	); err != nil {
		return CryptoOrder{}, false, err
	}

	newStatus := "confirming"
	var paidAt int64
	sweepSt := matched.SweepStatus
	if obs.RiskBlocked {
		newStatus = "risk_blocked"
	} else if obs.Confirmations >= obs.RequiredConfirmations {
		newStatus = "paid"
		paidAt = now
		if matched.Mode == string(ModeHDXPub) && sweepSt != "" {
			sweepSt = "ready_to_sweep"
		}
	}

	_, err = s.db.Exec(
		`UPDATE crypto_orders SET
			status = ?, detected_chain_id = ?, detected_network = ?, detected_token = ?,
			tx_hash = ?, log_index = ?, from_address = ?, paid_amount_usd = ?,
			confirmations = ?, required_confirmations = ?, explorer_url = ?,
			sweep_status = ?, paid_at = ?, updated_at = ?
		 WHERE order_id = ?`,
		newStatus, obs.ChainID, obs.Network, obs.TokenSymbol,
		obs.TxHash, obs.LogIndex, obs.FromAddress, formatCleanUSD(obs.AmountUSD),
		obs.Confirmations, obs.RequiredConfirmations, obs.ExplorerURL,
		sweepSt, paidAt, now, matched.OrderID,
	)
	if err != nil {
		return CryptoOrder{}, false, err
	}
	updated, _ := s.getOrderByMerchantNoLocked(matched.MerchantOrderNo)
	return updated, newStatus == "paid", nil
}

// 【功能】推进确认中订单的区块确认数并在达标时流转为已支付
func (s *Store) updateConfirmationForOrderLocked(orderID string, confs, reqConfs uint64) (CryptoOrder, bool, error) {
	var merchantNo, curStatus, mode, sweepSt string
	err := s.db.QueryRow(
		`SELECT merchant_order_no, status, mode, sweep_status FROM crypto_orders WHERE order_id = ?`,
		orderID,
	).Scan(&merchantNo, &curStatus, &mode, &sweepSt)
	if err != nil {
		return CryptoOrder{}, false, err
	}
	if curStatus != "confirming" {
		ord, _ := s.getOrderByMerchantNoLocked(merchantNo)
		return ord, false, nil
	}
	now := time.Now().Unix()
	justPaid := confs >= reqConfs
	nextStatus := "confirming"
	var paidAt int64
	if justPaid {
		nextStatus = "paid"
		paidAt = now
		if mode == string(ModeHDXPub) && sweepSt != "" {
			sweepSt = "ready_to_sweep"
		}
	}
	_, err = s.db.Exec(
		`UPDATE crypto_orders SET status = ?, confirmations = ?, required_confirmations = ?, sweep_status = ?, paid_at = CASE WHEN ? > 0 THEN ? ELSE paid_at END, updated_at = ?
		 WHERE order_id = ?`,
		nextStatus, confs, reqConfs, sweepSt, paidAt, paidAt, now, orderID,
	)
	if err != nil {
		return CryptoOrder{}, false, err
	}
	ord, _ := s.getOrderByMerchantNoLocked(merchantNo)
	return ord, justPaid, nil
}

// 【功能】列出待投递或需重试异步 Webhook 的已支付订单
func (s *Store) ListPendingWebhooks() ([]CryptoOrder, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	rows, err := s.db.Query(
		`SELECT order_id, merchant_order_no, mode, derivation_index, deposit_address,
		        base_amount_usd, pay_amount_usd, amount_cny, notify_url, status,
		        detected_chain_id, detected_network, detected_token, tx_hash, log_index,
		        from_address, paid_amount_usd, confirmations, required_confirmations,
		        explorer_url, webhook_delivered, webhook_attempts, sweep_status,
		        sweep_tx_hash, gas_topup_attempts, expires_at, paid_at, created_at, updated_at
		 FROM crypto_orders
		 WHERE status = 'paid' AND webhook_delivered = 0 AND notify_url != '' AND webhook_attempts < 8 AND next_webhook_at <= ?`,
		now,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CryptoOrder
	for rows.Next() {
		if ord, ok := scanOrderRows(rows); ok {
			out = append(out, ord)
		}
	}
	return out, nil
}

// 【功能】记录异步 Webhook 投递结果与指数退避下次重试时间
func (s *Store) MarkWebhookAttempt(orderID string, delivered bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	if delivered {
		_, _ = s.db.Exec(
			`UPDATE crypto_orders SET webhook_delivered = 1, webhook_attempts = webhook_attempts + 1, updated_at = ? WHERE order_id = ?`,
			now, orderID,
		)
		return
	}
	_, _ = s.db.Exec(
		`UPDATE crypto_orders
		 SET webhook_attempts = webhook_attempts + 1,
		     next_webhook_at = ? + (15 * (webhook_attempts + 1)),
		     updated_at = ?
		 WHERE order_id = ?`,
		now, now, orderID,
	)
}

// 【功能】列出处于待归集状态的 HD 子地址订单
func (s *Store) ListSweepableOrders() ([]CryptoOrder, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT order_id, merchant_order_no, mode, derivation_index, deposit_address,
		        base_amount_usd, pay_amount_usd, amount_cny, notify_url, status,
		        detected_chain_id, detected_network, detected_token, tx_hash, log_index,
		        from_address, paid_amount_usd, confirmations, required_confirmations,
		        explorer_url, webhook_delivered, webhook_attempts, sweep_status,
		        sweep_tx_hash, gas_topup_attempts, expires_at, paid_at, created_at, updated_at
		 FROM crypto_orders
		 WHERE status = 'paid' AND mode = 'hd_xpub' AND sweep_status IN ('ready_to_sweep', 'gas_topped_up')`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CryptoOrder
	for rows.Next() {
		if ord, ok := scanOrderRows(rows); ok {
			out = append(out, ord)
		}
	}
	return out, nil
}

// 【功能】更新 HD 子地址订单的补 Gas 或归集交易状态
func (s *Store) UpdateSweepState(orderID, sweepStatus, sweepTxHash string, incGasAttempt bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	inc := 0
	if incGasAttempt {
		inc = 1
	}
	_, _ = s.db.Exec(
		`UPDATE crypto_orders
		 SET sweep_status = ?, sweep_tx_hash = CASE WHEN ? != '' THEN ? ELSE sweep_tx_hash END,
		     gas_topup_attempts = gas_topup_attempts + ?, updated_at = ?
		 WHERE order_id = ?`,
		sweepStatus, sweepTxHash, sweepTxHash, inc, time.Now().Unix(), orderID,
	)
}

// 【功能】读取指定链上次扫描完成的区块高度游标
func (s *Store) GetChainCursor(chainID int64) (uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var blk int64
	err := s.db.QueryRow(`SELECT last_block FROM chain_cursors WHERE chain_id = ?`, chainID).Scan(&blk)
	if err != nil || blk <= 0 {
		return 0, false
	}
	return uint64(blk), true
}

// 【功能】保存指定链最新扫描完成的区块高度游标
func (s *Store) SaveChainCursor(chainID int64, block uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec(
		`INSERT INTO chain_cursors (chain_id, last_block, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(chain_id) DO UPDATE SET last_block = excluded.last_block, updated_at = excluded.updated_at`,
		chainID, int64(block), time.Now().Unix(),
	)
}

// 【功能】去除多余末尾零并至少保留两位小数格式化美元金额字符串
func formatCleanUSD(d decimal.Decimal) string {
	s4 := d.StringFixed(4)
	trimmed := strings.TrimRight(s4, "0")
	parts := strings.Split(trimmed, ".")
	if len(parts) == 1 {
		return parts[0] + ".00"
	}
	if len(parts[1]) < 2 {
		return parts[0] + "." + parts[1] + strings.Repeat("0", 2-len(parts[1]))
	}
	return trimmed
}

// 【功能】扫描单行 SQL 查询结果为 CryptoOrder 对象
func scanOrderRow(row *sql.Row) (CryptoOrder, bool) {
	var o CryptoOrder
	var delivered int
	err := row.Scan(
		&o.OrderID, &o.MerchantOrderNo, &o.Mode, &o.DerivationIndex, &o.DepositAddress,
		&o.BaseAmountUSD, &o.PayAmountUSD, &o.AmountCNY, &o.NotifyURL, &o.Status,
		&o.DetectedChainID, &o.DetectedNetwork, &o.DetectedToken, &o.TxHash, &o.LogIndex,
		&o.FromAddress, &o.PaidAmountUSD, &o.Confirmations, &o.RequiredConfirmations,
		&o.ExplorerURL, &delivered, &o.WebhookAttempts, &o.SweepStatus,
		&o.SweepTxHash, &o.GasTopupAttempts, &o.ExpiresAt, &o.PaidAt, &o.CreatedAt, &o.UpdatedAt,
	)
	if err != nil {
		return CryptoOrder{}, false
	}
	o.WebhookDelivered = delivered == 1
	return o, true
}

// 【功能】扫描多行游标当前行为 CryptoOrder 对象
func scanOrderRows(rows *sql.Rows) (CryptoOrder, bool) {
	var o CryptoOrder
	var delivered int
	err := rows.Scan(
		&o.OrderID, &o.MerchantOrderNo, &o.Mode, &o.DerivationIndex, &o.DepositAddress,
		&o.BaseAmountUSD, &o.PayAmountUSD, &o.AmountCNY, &o.NotifyURL, &o.Status,
		&o.DetectedChainID, &o.DetectedNetwork, &o.DetectedToken, &o.TxHash, &o.LogIndex,
		&o.FromAddress, &o.PaidAmountUSD, &o.Confirmations, &o.RequiredConfirmations,
		&o.ExplorerURL, &delivered, &o.WebhookAttempts, &o.SweepStatus,
		&o.SweepTxHash, &o.GasTopupAttempts, &o.ExpiresAt, &o.PaidAt, &o.CreatedAt, &o.UpdatedAt,
	)
	if err != nil {
		return CryptoOrder{}, false
	}
	o.WebhookDelivered = delivered == 1
	return o, true
}

// 【功能】返回第一个非空去空白字符串
func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}
