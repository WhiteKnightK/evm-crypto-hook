package gateway

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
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

	MinValidDepositUSD     = "0.01"
	SettlementToleranceUSD = "0.01"
)

type RuntimeConfig struct {
	TreasuryAddress string  `json:"treasury_address"`
	AccountXPub     string  `json:"account_xpub"`
	EnabledChains   string  `json:"enabled_chains"`
	CnyUsdRate      float64 `json:"cny_usd_rate"`
	OrderTTLSeconds int     `json:"order_ttl_seconds"`
}

type CryptoOrderDeposit struct {
	ID                    int64  `json:"id"`
	OrderID               string `json:"order_id"`
	MerchantOrderNo       string `json:"merchant_order_no"`
	DepositAddress        string `json:"deposit_address"`
	DerivationIndex       int    `json:"derivation_index"`
	ChainID               int64  `json:"chain_id"`
	Network               string `json:"network"`
	TokenSymbol           string `json:"token_symbol"`
	TokenAddress          string `json:"token_address"`
	TokenDecimals         int    `json:"token_decimals"`
	FromAddress           string `json:"from_address"`
	TxHash                string `json:"tx_hash"`
	LogIndex              int    `json:"log_index"`
	BlockNumber           uint64 `json:"block_number"`
	Confirmations         uint64 `json:"confirmations"`
	RequiredConfirmations uint64 `json:"required_confirmations"`
	AmountAtomic          string `json:"amount_atomic"`
	AmountUSD             string `json:"amount_usd"`
	Status                string `json:"status"`
	RiskStatus            string `json:"risk_status"`
	RiskReason            string `json:"risk_reason,omitempty"`
	ExplorerURL           string `json:"explorer_url,omitempty"`
	SweepStatus           string `json:"sweep_status,omitempty"`
	SweepTxHash           string `json:"sweep_tx_hash,omitempty"`
	GasTopupAttempts      int    `json:"gas_topup_attempts,omitempty"`
	CreatedAt             int64  `json:"created_at"`
	UpdatedAt             int64  `json:"updated_at"`
}

type CryptoOrder struct {
	OrderID               string               `json:"order_id"`
	MerchantOrderNo       string               `json:"merchant_order_no"`
	Mode                  string               `json:"mode"`
	DerivationIndex       int                  `json:"derivation_index"`
	DepositAddress        string               `json:"deposit_address"`
	BaseAmountUSD         string               `json:"base_amount_usd"`
	PayAmountUSD          string               `json:"pay_amount_usd"`
	AmountCNY             float64              `json:"amount_cny,omitempty"`
	NotifyURL             string               `json:"notify_url"`
	Status                string               `json:"status"`
	DetectedChainID       int64                `json:"detected_chain_id,omitempty"`
	DetectedNetwork       string               `json:"detected_network,omitempty"`
	DetectedToken         string               `json:"detected_token,omitempty"`
	TxHash                string               `json:"tx_hash,omitempty"`
	LogIndex              int                  `json:"log_index,omitempty"`
	FromAddress           string               `json:"from_address,omitempty"`
	PaidAmountUSD         string               `json:"paid_amount_usd,omitempty"`
	DetectedTotalUSD      string               `json:"detected_total_usd"`
	ConfirmedTotalUSD     string               `json:"confirmed_total_usd"`
	UnconfirmedTotalUSD   string               `json:"unconfirmed_total_usd"`
	ShortfallUSD          string               `json:"shortfall_usd"`
	OverpaidUSD           string               `json:"overpaid_usd"`
	DepositCount          int                  `json:"deposit_count"`
	Deposits              []CryptoOrderDeposit `json:"deposits"`
	Confirmations         uint64               `json:"confirmations"`
	RequiredConfirmations uint64               `json:"required_confirmations"`
	ExplorerURL           string               `json:"explorer_url,omitempty"`
	WebhookDelivered      bool                 `json:"webhook_delivered"`
	WebhookAttempts       int                  `json:"webhook_attempts"`
	SweepStatus           string               `json:"sweep_status,omitempty"`
	SweepTxHash           string               `json:"sweep_tx_hash,omitempty"`
	GasTopupAttempts      int                  `json:"gas_topup_attempts,omitempty"`
	ExpiresAt             int64                `json:"expires_at"`
	PaidAt                int64                `json:"paid_at,omitempty"`
	CreatedAt             int64                `json:"created_at"`
	UpdatedAt             int64                `json:"updated_at"`
}

type BelowThresholdChainInfo struct {
	ChainID        int64  `json:"chain_id"`
	Network        string `json:"network"`
	TokenSymbol    string `json:"token_symbol"`
	AccumulatedUSD string `json:"accumulated_usd"`
	MinSweepUSD    string `json:"min_sweep_usd"`
}

type SettlementCheckResult struct {
	Outcome           string                    `json:"outcome"`
	Enough            bool                      `json:"enough"`
	JustPaid          bool                      `json:"just_paid"`
	BaseAmountUSD     string                    `json:"base_amount_usd"`
	DetectedTotalUSD  string                    `json:"detected_total_usd"`
	ConfirmedTotalUSD string                    `json:"confirmed_total_usd"`
	UnconfirmedUSD    string                    `json:"unconfirmed_total_usd"`
	ShortfallUSD      string                    `json:"shortfall_usd"`
	OverpaidUSD       string                    `json:"overpaid_usd"`
	ConfirmedCount    int                       `json:"confirmed_count"`
	ConfirmingCount   int                       `json:"confirming_count"`
	RiskBlockedCount  int                       `json:"risk_blocked_count"`
	BelowThreshold    []BelowThresholdChainInfo `json:"below_threshold,omitempty"`
	Deposits          []CryptoOrderDeposit      `json:"deposits"`
}

type Store struct {
	db *sql.DB
	mu sync.Mutex
}

// 【功能】初始化 SQLite 数据库连接与全部订单、多链分笔存款明细、防重放及游标表结构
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
		overpaid_usd TEXT NOT NULL DEFAULT '0.00',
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

	CREATE TABLE IF NOT EXISTS crypto_order_deposits (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		order_id TEXT NOT NULL,
		merchant_order_no TEXT NOT NULL,
		deposit_address TEXT NOT NULL,
		derivation_index INTEGER NOT NULL DEFAULT -1,
		chain_id INTEGER NOT NULL,
		network TEXT NOT NULL,
		token_symbol TEXT NOT NULL,
		token_address TEXT NOT NULL,
		token_decimals INTEGER NOT NULL DEFAULT 6,
		from_address TEXT NOT NULL DEFAULT '',
		tx_hash TEXT NOT NULL,
		log_index INTEGER NOT NULL DEFAULT 0,
		block_number INTEGER NOT NULL DEFAULT 0,
		confirmations INTEGER NOT NULL DEFAULT 0,
		required_confirmations INTEGER NOT NULL DEFAULT 1,
		amount_atomic TEXT NOT NULL DEFAULT '0',
		amount_usd TEXT NOT NULL,
		status TEXT NOT NULL DEFAULT 'detected',
		risk_status TEXT NOT NULL DEFAULT 'allow',
		risk_reason TEXT NOT NULL DEFAULT '',
		explorer_url TEXT NOT NULL DEFAULT '',
		sweep_status TEXT NOT NULL DEFAULT 'pending',
		sweep_tx_hash TEXT NOT NULL DEFAULT '',
		gas_topup_attempts INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL,
		UNIQUE (chain_id, tx_hash, log_index)
	);
	CREATE INDEX IF NOT EXISTS idx_crypto_order_deposits_order ON crypto_order_deposits(order_id, created_at);
	CREATE INDEX IF NOT EXISTS idx_crypto_order_deposits_sweep ON crypto_order_deposits(sweep_status, status);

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
	_, _ = db.Exec(`ALTER TABLE crypto_orders ADD COLUMN overpaid_usd TEXT NOT NULL DEFAULT '0.00'`)
	_, _ = db.Exec(`ALTER TABLE crypto_order_deposits ADD COLUMN gas_topup_tx_hash TEXT NOT NULL DEFAULT ''`)
	_, _ = db.Exec(`ALTER TABLE crypto_order_deposits ADD COLUMN gas_quote_meta TEXT NOT NULL DEFAULT ''`)
	_, _ = db.Exec(`ALTER TABLE crypto_order_deposits ADD COLUMN last_error TEXT NOT NULL DEFAULT ''`)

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
		"enabled_chains":    firstNonEmptyStr(os.Getenv("ENABLED_CHAINS"), DefaultEnabledChainsCSV),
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
		EnabledChains:   DefaultEnabledChainsCSV,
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
			if f, err := strconv.ParseFloat(v, 64); err == nil && f >= 4.5 && f <= 10.0 {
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
		chains = DefaultEnabledChainsCSV
	}
	if len(ResolveActiveChains(chains)) == 0 {
		return RuntimeConfig{}, errors.New("enabled_chains matched no supported EVM chains")
	}

	rate := patch.CnyUsdRate
	if rate < 4.5 || rate > 10.0 {
		return RuntimeConfig{}, errors.New("cny_usd_rate must be between 4.50 and 10.00")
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

// 【功能】幂等创建或复用待支付加密订单（HD 模式每单独立专属地址且不要求精确尾数）
func (s *Store) CreateOrGetOrder(in CreateOrderInput) (CryptoOrder, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().Unix()
	s.expireEmptyPendingOrdersLocked(now)

	cfg := s.GetRuntimeConfig()
	mode := ResolveMode(cfg)
	if mode == ModeUnconfigured {
		return CryptoOrder{}, errors.New("crypto gateway has no treasury_address or account_xpub configured")
	}

	if existing, ok := s.getOrderByMerchantNoLocked(in.MerchantOrderNo); ok {
		if existing.Status == "paid" || existing.Status == "confirming" || existing.Status == "underpaid" || existing.DepositCount > 0 {
			if existing.Mode == string(mode) || existing.DepositCount > 0 || existing.Status == "paid" {
				return existing, nil
			}
		}
		if existing.Status == "pending" && existing.ExpiresAt > now && existing.Mode == string(mode) {
			return existing, nil
		}
		if existing.DepositCount == 0 && existing.Status != "paid" {
			_, _ = s.db.Exec(`DELETE FROM crypto_orders WHERE merchant_order_no = ?`, in.MerchantOrderNo)
		} else {
			return existing, nil
		}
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

// 【功能】仅将没有任何已检出转账记录的超时待支付订单标记为过期（已有分笔入账的订单永不作废）
func (s *Store) expireEmptyPendingOrdersLocked(now int64) {
	_, _ = s.db.Exec(
		`UPDATE crypto_orders
		 SET status = 'expired', updated_at = ?
		 WHERE status = 'pending' AND expires_at <= ?
		   AND NOT EXISTS (SELECT 1 FROM crypto_order_deposits d WHERE d.order_id = crypto_orders.order_id)`,
		now, now,
	)
}

// 【功能】在单收款地址模式下为并发待支付订单分配唯一 4 位小数金额（防撞单）
func (s *Store) allocateUniqueAmountLocked(depositAddr string, baseUSD decimal.Decimal, now int64) (decimal.Decimal, error) {
	rows, err := s.db.Query(
		`SELECT pay_amount_usd FROM crypto_orders
		 WHERE LOWER(deposit_address) = LOWER(?) AND status IN ('pending', 'confirming', 'underpaid') AND expires_at > ?`,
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

// 【功能】按商户订单号查询加密订单详情及全部多链入账记录
func (s *Store) GetOrderByMerchantNo(merchantOrderNo string) (CryptoOrder, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireEmptyPendingOrdersLocked(time.Now().Unix())
	return s.getOrderByMerchantNoLocked(merchantOrderNo)
}

// 【功能】内部无锁读取单笔订单并聚合其多链分笔存款总额、差额与超付额
func (s *Store) getOrderByMerchantNoLocked(merchantOrderNo string) (CryptoOrder, bool) {
	row := s.db.QueryRow(
		`SELECT order_id, merchant_order_no, mode, derivation_index, deposit_address,
		        base_amount_usd, pay_amount_usd, amount_cny, notify_url, status,
		        detected_chain_id, detected_network, detected_token, tx_hash, log_index,
		        from_address, paid_amount_usd, overpaid_usd, confirmations, required_confirmations,
		        explorer_url, webhook_delivered, webhook_attempts, sweep_status,
		        sweep_tx_hash, gas_topup_attempts, expires_at, paid_at, created_at, updated_at
		 FROM crypto_orders WHERE merchant_order_no = ?`,
		merchantOrderNo,
	)
	ord, ok := scanOrderRow(row)
	if !ok {
		return CryptoOrder{}, false
	}
	s.populateOrderDepositsLocked(&ord)
	return ord, true
}

// 【功能】加载订单关联的多链存款明细并按各链最低归集门槛计算有效确认总额、待补差额与超付金额
func (s *Store) populateOrderDepositsLocked(ord *CryptoOrder) {
	deposits := s.listDepositsByOrderIDLocked(ord.OrderID)
	ord.Deposits = deposits
	ord.DepositCount = len(deposits)

	baseUSD, _ := decimal.NewFromString(ord.BaseAmountUSD)
	detectedTotal := decimal.Zero
	unconfirmedTotal := decimal.Zero

	type chainTokBucket struct {
		chainID int64
		sum     decimal.Decimal
	}
	confirmedBuckets := make(map[string]*chainTokBucket)

	for _, dep := range deposits {
		if dep.RiskStatus != "allow" || dep.Status == "failed" || dep.Status == "risk_blocked" {
			continue
		}
		amt, err := decimal.NewFromString(dep.AmountUSD)
		if err != nil || amt.LessThanOrEqual(decimal.Zero) {
			continue
		}
		detectedTotal = detectedTotal.Add(amt)
		if dep.Status == "confirmed" || dep.Status == "settled" {
			key := fmt.Sprintf("%d:%s", dep.ChainID, strings.ToLower(dep.TokenAddress))
			b, exists := confirmedBuckets[key]
			if !exists {
				b = &chainTokBucket{chainID: dep.ChainID, sum: decimal.Zero}
				confirmedBuckets[key] = b
			}
			b.sum = b.sum.Add(amt)
		} else if dep.Status == "detected" {
			unconfirmedTotal = unconfirmedTotal.Add(amt)
		}
	}

	confirmedTotal := decimal.Zero
	for _, b := range confirmedBuckets {
		minSweep := decimal.Zero
		if ord.Mode == string(ModeHDXPub) {
			if ch, ok := FindBuiltinChain(b.chainID); ok && ch.MinSweepUSD != "" {
				if parsed, err := decimal.NewFromString(ch.MinSweepUSD); err == nil && parsed.IsPositive() {
					minSweep = parsed
				}
			}
		}
		if b.sum.GreaterThanOrEqual(minSweep) {
			confirmedTotal = confirmedTotal.Add(b.sum)
		}
	}

	if ord.DepositCount == 0 && ord.Status == "paid" && ord.PaidAmountUSD != "" {
		if legacyPaid, err := decimal.NewFromString(ord.PaidAmountUSD); err == nil && legacyPaid.IsPositive() {
			detectedTotal = legacyPaid
			confirmedTotal = legacyPaid
		}
	}

	tol := decimal.RequireFromString(SettlementToleranceUSD)
	shortfall := baseUSD.Sub(confirmedTotal)
	if shortfall.LessThanOrEqual(tol) {
		shortfall = decimal.Zero
	}
	overpaid := confirmedTotal.Sub(baseUSD)
	if overpaid.LessThanOrEqual(tol) {
		overpaid = decimal.Zero
	}

	ord.DetectedTotalUSD = formatCleanUSD(detectedTotal)
	ord.ConfirmedTotalUSD = formatCleanUSD(confirmedTotal)
	ord.UnconfirmedTotalUSD = formatCleanUSD(unconfirmedTotal)
	ord.ShortfallUSD = shortfall.Round(2).StringFixed(2)
	if !(ord.Status == "paid" && ord.OverpaidUSD != "" && ord.OverpaidUSD != "0.00" && overpaid.IsZero()) {
		ord.OverpaidUSD = overpaid.Round(2).StringFixed(2)
	}
}

// 【功能】内部无锁按订单 ID 查询多链存款明细列表
func (s *Store) listDepositsByOrderIDLocked(orderID string) []CryptoOrderDeposit {
	rows, err := s.db.Query(
		`SELECT id, order_id, merchant_order_no, deposit_address, derivation_index,
		        chain_id, network, token_symbol, token_address, token_decimals,
		        from_address, tx_hash, log_index, block_number, confirmations,
		        required_confirmations, amount_atomic, amount_usd, status,
		        risk_status, risk_reason, explorer_url, sweep_status, sweep_tx_hash,
		        gas_topup_attempts, created_at, updated_at
		 FROM crypto_order_deposits
		 WHERE order_id = ?
		 ORDER BY id DESC`,
		orderID,
	)
	if err != nil {
		return []CryptoOrderDeposit{}
	}
	defer rows.Close()
	out := make([]CryptoOrderDeposit, 0)
	for rows.Next() {
		var d CryptoOrderDeposit
		var blk, confs, reqConfs int64
		if err := rows.Scan(
			&d.ID, &d.OrderID, &d.MerchantOrderNo, &d.DepositAddress, &d.DerivationIndex,
			&d.ChainID, &d.Network, &d.TokenSymbol, &d.TokenAddress, &d.TokenDecimals,
			&d.FromAddress, &d.TxHash, &d.LogIndex, &blk, &confs,
			&reqConfs, &d.AmountAtomic, &d.AmountUSD, &d.Status,
			&d.RiskStatus, &d.RiskReason, &d.ExplorerURL, &d.SweepStatus, &d.SweepTxHash,
			&d.GasTopupAttempts, &d.CreatedAt, &d.UpdatedAt,
		); err == nil {
			if blk > 0 {
				d.BlockNumber = uint64(blk)
			}
			if confs > 0 {
				d.Confirmations = uint64(confs)
			}
			if reqConfs > 0 {
				d.RequiredConfirmations = uint64(reqConfs)
			}
			out = append(out, d)
		}
	}
	return out
}

// 【功能】列出所有当前需要链上监听的活跃订单（含部分到账单、确认中单与宽限期内 HD 专属地址单）
func (s *Store) ListWatchableOrders() ([]CryptoOrder, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	s.expireEmptyPendingOrdersLocked(now)
	cutoff := now - 7200
	paidCutoff := now - 900
	rows, err := s.db.Query(
		`SELECT order_id, merchant_order_no, mode, derivation_index, deposit_address,
		        base_amount_usd, pay_amount_usd, amount_cny, notify_url, status,
		        detected_chain_id, detected_network, detected_token, tx_hash, log_index,
		        from_address, paid_amount_usd, overpaid_usd, confirmations, required_confirmations,
		        explorer_url, webhook_delivered, webhook_attempts, sweep_status,
		        sweep_tx_hash, gas_topup_attempts, expires_at, paid_at, created_at, updated_at
		 FROM crypto_orders
		 WHERE status IN ('pending', 'confirming', 'underpaid')
		    OR (status = 'expired' AND mode = 'hd_xpub' AND expires_at >= ?)
		    OR (status = 'paid' AND mode = 'hd_xpub' AND paid_at >= ?)`,
		cutoff, paidCutoff,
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
	for i := range list {
		s.populateOrderDepositsLocked(&list[i])
	}
	return list, nil
}

type TransferObservation struct {
	TargetMerchantNo      string
	ChainID               int64
	Network               string
	TokenSymbol           string
	TokenAddress          string
	TokenDecimals         int
	TxHash                string
	LogIndex              int
	BlockNumber           uint64
	Confirmations         uint64
	RequiredConfirmations uint64
	ExplorerURL           string
	FromAddress           string
	ToAddress             string
	AmountAtomic          *big.Int
	AmountUSD             decimal.Decimal
	RiskBlocked           bool
	RiskReason            string
	AutoSettleIfEnough    bool
}

// 【功能】记录多链任意金额分笔转账到对应订单并支持达标结算与防重放推进确认数
func (s *Store) MatchAndRecordTransfer(obs TransferObservation) (CryptoOrder, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	minFloor := decimal.RequireFromString(MinValidDepositUSD)
	normTx := strings.ToLower(strings.TrimSpace(obs.TxHash))
	if normTx == "" {
		return CryptoOrder{}, false, nil
	}

	var existingID int64
	var existingOrderID string
	err := s.db.QueryRow(
		`SELECT id, order_id FROM crypto_order_deposits WHERE chain_id = ? AND LOWER(tx_hash) = ? AND log_index = ?`,
		obs.ChainID, normTx, obs.LogIndex,
	).Scan(&existingID, &existingOrderID)
	if err == nil && existingID > 0 {
		return s.advanceExistingDepositLocked(existingID, existingOrderID, obs.Confirmations, obs.RequiredConfirmations, obs.AutoSettleIfEnough)
	}

	if obs.AmountUSD.LessThan(minFloor) {
		return CryptoOrder{}, false, nil
	}

	matched, ok := s.matchOrderForTransferLocked(obs)
	if !ok {
		return CryptoOrder{}, false, nil
	}

	now := time.Now().Unix()
	depStatus := "detected"
	riskStatus := "allow"
	if obs.RiskBlocked {
		depStatus = "risk_blocked"
		riskStatus = "blocked"
	} else if obs.Confirmations >= obs.RequiredConfirmations {
		depStatus = "confirmed"
	}

	rawAtomic := "0"
	if obs.AmountAtomic != nil && obs.AmountAtomic.Sign() > 0 {
		rawAtomic = obs.AmountAtomic.String()
	} else if obs.TokenDecimals > 0 {
		rawAtomic = obs.AmountUSD.Shift(int32(obs.TokenDecimals)).Round(0).BigInt().String()
	}
	tokenAddr := obs.TokenAddress
	if common.IsHexAddress(tokenAddr) {
		tokenAddr = common.HexToAddress(tokenAddr).Hex()
	}
	tokenDecimals := obs.TokenDecimals
	if tokenDecimals <= 0 {
		tokenDecimals = 6
	}

	if strings.HasPrefix(normTx, "0x") && obs.AmountAtomic != nil && obs.AmountAtomic.Sign() > 0 {
		s.reduceSyntheticAnchorsLocked(matched.OrderID, obs.ChainID, tokenAddr, tokenDecimals, obs.AmountAtomic, now)
	}

	_, err = s.db.Exec(
		`INSERT INTO crypto_order_deposits (
			order_id, merchant_order_no, deposit_address, derivation_index,
			chain_id, network, token_symbol, token_address, token_decimals,
			from_address, tx_hash, log_index, block_number, confirmations,
			required_confirmations, amount_atomic, amount_usd, status,
			risk_status, risk_reason, explorer_url, sweep_status, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)`,
		matched.OrderID, matched.MerchantOrderNo, matched.DepositAddress, matched.DerivationIndex,
		obs.ChainID, obs.Network, obs.TokenSymbol, tokenAddr, tokenDecimals,
		obs.FromAddress, obs.TxHash, obs.LogIndex, int64(obs.BlockNumber), int64(obs.Confirmations),
		int64(obs.RequiredConfirmations), rawAtomic, formatCleanUSD(obs.AmountUSD), depStatus,
		riskStatus, obs.RiskReason, obs.ExplorerURL, now, now,
	)
	if err != nil {
		return CryptoOrder{}, false, err
	}
	_, _ = s.db.Exec(
		`INSERT OR IGNORE INTO seen_transfers (chain_id, tx_hash, log_index, order_id, amount_usd, created_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		obs.ChainID, normTx, obs.LogIndex, matched.OrderID, formatCleanUSD(obs.AmountUSD), now,
	)

	cfg := s.GetRuntimeConfig()
	newExpiry := now + int64(cfg.OrderTTLSeconds)
	if newExpiry < matched.ExpiresAt {
		newExpiry = matched.ExpiresAt
	}
	_, _ = s.db.Exec(
		`UPDATE crypto_orders SET
			detected_chain_id = ?, detected_network = ?, detected_token = ?,
			tx_hash = ?, log_index = ?, from_address = ?,
			confirmations = ?, required_confirmations = ?, explorer_url = ?,
			expires_at = ?, updated_at = ?
		 WHERE order_id = ?`,
		obs.ChainID, obs.Network, obs.TokenSymbol,
		obs.TxHash, obs.LogIndex, obs.FromAddress,
		int64(obs.Confirmations), int64(obs.RequiredConfirmations), obs.ExplorerURL,
		newExpiry, now, matched.OrderID,
	)

	shouldAutoSettle := obs.AutoSettleIfEnough || matched.Mode == string(ModeSingleWallet) || matched.Status == "paid"
	ord, justPaid := s.recomputeOrderProgressLocked(matched.MerchantOrderNo, shouldAutoSettle, now)
	return ord, justPaid, nil
}

// 【功能】为观察到的链上转账定位目标订单（HD 模式按专属地址不限金额匹配，单地址模式支持钱包显式交哈希或 4 位小数防撞匹配）
func (s *Store) matchOrderForTransferLocked(obs TransferObservation) (CryptoOrder, bool) {
	now := time.Now().Unix()
	if strings.TrimSpace(obs.TargetMerchantNo) != "" {
		if ord, ok := s.getOrderByMerchantNoLocked(obs.TargetMerchantNo); ok {
			if !strings.EqualFold(ord.DepositAddress, obs.ToAddress) {
				return CryptoOrder{}, false
			}
			if ord.Mode == string(ModeHDXPub) {
				return ord, true
			}
			if ord.Status != "pending" && ord.Status != "confirming" && ord.Status != "underpaid" {
				return CryptoOrder{}, false
			}
			if ord.ExpiresAt <= now-300 {
				return CryptoOrder{}, false
			}
			payTarget, err := decimal.NewFromString(ord.PayAmountUSD)
			if err != nil {
				return CryptoOrder{}, false
			}
			if obs.AmountUSD.Sub(payTarget).Abs().LessThanOrEqual(decimal.RequireFromString("0.00005")) {
				return ord, true
			}
			return CryptoOrder{}, false
		}
	}

	cutoff := now - 7200
	rows, err := s.db.Query(
		`SELECT order_id, merchant_order_no, mode, derivation_index, deposit_address,
		        base_amount_usd, pay_amount_usd, amount_cny, notify_url, status,
		        detected_chain_id, detected_network, detected_token, tx_hash, log_index,
		        from_address, paid_amount_usd, overpaid_usd, confirmations, required_confirmations,
		        explorer_url, webhook_delivered, webhook_attempts, sweep_status,
		        sweep_tx_hash, gas_topup_attempts, expires_at, paid_at, created_at, updated_at
		 FROM crypto_orders
		 WHERE LOWER(deposit_address) = LOWER(?)
		   AND (status IN ('pending', 'confirming', 'underpaid')
		        OR (status = 'expired' AND mode = 'hd_xpub' AND expires_at >= ?)
		        OR (status = 'paid' AND mode = 'hd_xpub'))
		 ORDER BY CASE WHEN status IN ('pending', 'confirming', 'underpaid') THEN 0 ELSE 1 END, created_at DESC`,
		obs.ToAddress, cutoff,
	)
	if err != nil {
		return CryptoOrder{}, false
	}
	var candidates []CryptoOrder
	for rows.Next() {
		if ord, ok := scanOrderRows(rows); ok {
			candidates = append(candidates, ord)
		}
	}
	_ = rows.Close()

	for _, c := range candidates {
		if c.Mode == string(ModeHDXPub) {
			return c, true
		}
		payTarget, err := decimal.NewFromString(c.PayAmountUSD)
		if err != nil {
			continue
		}
		diff := obs.AmountUSD.Sub(payTarget).Abs()
		if diff.LessThanOrEqual(decimal.RequireFromString("0.00005")) {
			return c, true
		}
	}
	return CryptoOrder{}, false
}

// 【功能】当真实 Transfer 日志回溯补齐后扣减或清理同链同代币的 anc: 余额锚定兜底记录防重复计入
func (s *Store) reduceSyntheticAnchorsLocked(orderID string, chainID int64, tokenAddr string, decimals int, realAtomic *big.Int, now int64) {
	rows, err := s.db.Query(
		`SELECT id, amount_atomic FROM crypto_order_deposits
		 WHERE order_id = ? AND chain_id = ? AND LOWER(token_address) = LOWER(?)
		   AND tx_hash LIKE 'anc:%' AND status IN ('detected', 'confirmed')
		 ORDER BY id ASC`,
		orderID, chainID, tokenAddr,
	)
	if err != nil {
		return
	}
	type ancItem struct {
		id     int64
		atomic *big.Int
	}
	var items []ancItem
	for rows.Next() {
		var id int64
		var raw string
		if rows.Scan(&id, &raw) == nil {
			if v, ok := new(big.Int).SetString(raw, 10); ok && v.Sign() > 0 {
				items = append(items, ancItem{id: id, atomic: v})
			}
		}
	}
	_ = rows.Close()

	rem := new(big.Int).Set(realAtomic)
	for _, it := range items {
		if rem.Sign() <= 0 {
			break
		}
		if it.atomic.Cmp(rem) <= 0 {
			rem.Sub(rem, it.atomic)
			_, _ = s.db.Exec(`DELETE FROM crypto_order_deposits WHERE id = ?`, it.id)
		} else {
			left := new(big.Int).Sub(it.atomic, rem)
			rem.SetInt64(0)
			leftUSD := formatCleanUSD(AtomicToUSD(left, decimals))
			_, _ = s.db.Exec(
				`UPDATE crypto_order_deposits SET amount_atomic = ?, amount_usd = ?, updated_at = ? WHERE id = ?`,
				left.String(), leftUSD, now, it.id,
			)
		}
	}
}

// 【功能】在 RPC 日志被裁剪时按 Multicall3 链上真实未记账余额锚定兜底入库（anc: 记录）
func (s *Store) ReconcileBalanceAnchorDeposit(
	merchantOrderNo string,
	chain ChainSpec,
	tok TokenSpec,
	liveBalance *big.Int,
	latestBlock uint64,
	confirmedAtSafeBlock bool,
) (CryptoOrder, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if liveBalance == nil || liveBalance.Sign() <= 0 {
		return CryptoOrder{}, false, nil
	}
	ord, ok := s.getOrderByMerchantNoLocked(merchantOrderNo)
	if !ok || ord.Mode != string(ModeHDXPub) {
		return ord, false, nil
	}

	var inFlight int
	_ = s.db.QueryRow(
		`SELECT COUNT(*) FROM crypto_order_deposits
		 WHERE order_id = ? AND chain_id = ? AND LOWER(token_address) = LOWER(?)
		   AND sweep_status IN ('gas_topped_up', 'sweeping')`,
		ord.OrderID, chain.ChainID, tok.Address,
	).Scan(&inFlight)
	if inFlight > 0 {
		return ord, false, nil
	}

	rows, err := s.db.Query(
		`SELECT amount_atomic FROM crypto_order_deposits
		 WHERE order_id = ? AND chain_id = ? AND LOWER(token_address) = LOWER(?)
		   AND sweep_status != 'swept' AND status != 'failed'`,
		ord.OrderID, chain.ChainID, tok.Address,
	)
	if err != nil {
		return ord, false, err
	}
	accounted := big.NewInt(0)
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) == nil {
			if v, ok := new(big.Int).SetString(raw, 10); ok && v.Sign() > 0 {
				accounted.Add(accounted, v)
			}
		}
	}
	_ = rows.Close()

	residual := new(big.Int).Sub(liveBalance, accounted)
	if residual.Sign() <= 0 {
		return ord, false, nil
	}
	residualUSD := AtomicToUSD(residual, tok.Decimals)
	if residualUSD.LessThan(decimal.RequireFromString(MinValidDepositUSD)) {
		return ord, false, nil
	}

	now := time.Now().Unix()
	depStatus := "detected"
	confs := uint64(1)
	if confirmedAtSafeBlock || chain.RequiredConfirmations <= 1 {
		depStatus = "confirmed"
		confs = chain.RequiredConfirmations
	}

	var existingID int64
	var existingRaw string
	err = s.db.QueryRow(
		`SELECT id, amount_atomic FROM crypto_order_deposits
		 WHERE order_id = ? AND chain_id = ? AND LOWER(token_address) = LOWER(?)
		   AND tx_hash LIKE 'anc:%' AND status IN ('detected', 'confirmed')
		 ORDER BY id DESC LIMIT 1`,
		ord.OrderID, chain.ChainID, tok.Address,
	).Scan(&existingID, &existingRaw)
	if err == nil && existingID > 0 {
		if prev, ok := new(big.Int).SetString(existingRaw, 10); ok && prev.Sign() >= 0 {
			nextTotal := new(big.Int).Add(prev, residual)
			nextUSD := formatCleanUSD(AtomicToUSD(nextTotal, tok.Decimals))
			_, _ = s.db.Exec(
				`UPDATE crypto_order_deposits
				 SET amount_atomic = ?, amount_usd = ?, block_number = ?, confirmations = ?, status = ?, updated_at = ?
				 WHERE id = ?`,
				nextTotal.String(), nextUSD, int64(latestBlock), int64(confs), depStatus, now, existingID,
			)
			updated, justPaid := s.recomputeOrderProgressLocked(ord.MerchantOrderNo, false, now)
			return updated, justPaid, nil
		}
	}

	ancHash := fmt.Sprintf("anc:%d:%s:%d:%d", chain.ChainID, strings.ToLower(tok.Address[2:10]), ord.DerivationIndex, time.Now().UnixNano())
	_, err = s.db.Exec(
		`INSERT INTO crypto_order_deposits (
			order_id, merchant_order_no, deposit_address, derivation_index,
			chain_id, network, token_symbol, token_address, token_decimals,
			from_address, tx_hash, log_index, block_number, confirmations,
			required_confirmations, amount_atomic, amount_usd, status,
			risk_status, risk_reason, explorer_url, sweep_status, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '', ?, 0, ?, ?, ?, ?, ?, ?, 'allow', '', '', 'pending', ?, ?)`,
		ord.OrderID, ord.MerchantOrderNo, ord.DepositAddress, ord.DerivationIndex,
		chain.ChainID, chain.ID, tok.Symbol, common.HexToAddress(tok.Address).Hex(), tok.Decimals,
		ancHash, int64(latestBlock), int64(confs), int64(chain.RequiredConfirmations),
		residual.String(), formatCleanUSD(residualUSD), depStatus, now, now,
	)
	if err != nil {
		return ord, false, err
	}
	updated, justPaid := s.recomputeOrderProgressLocked(ord.MerchantOrderNo, false, now)
	return updated, justPaid, nil
}

// 【功能】统计订单在单条链单种代币上尚未归集出子地址的已记录原子总额
func (s *Store) SumUnsweptOrderDepositAtomic(orderID string, chainID int64, tokenAddress string) *big.Int {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT amount_atomic FROM crypto_order_deposits
		 WHERE order_id = ? AND chain_id = ? AND LOWER(token_address) = LOWER(?)
		   AND sweep_status != 'swept' AND status != 'failed'`,
		orderID, chainID, tokenAddress,
	)
	if err != nil {
		return big.NewInt(0)
	}
	defer rows.Close()
	sum := big.NewInt(0)
	for rows.Next() {
		var raw string
		if rows.Scan(&raw) == nil {
			if v, ok := new(big.Int).SetString(raw, 10); ok && v.Sign() > 0 {
				sum.Add(sum, v)
			}
		}
	}
	return sum
}

// 【功能】推进已有存款记录的区块确认数并在确认完成时重算订单状态
func (s *Store) advanceExistingDepositLocked(depositID int64, orderID string, confs, reqConfs uint64, autoSettle bool) (CryptoOrder, bool, error) {
	var curStatus, riskStatus, merchantNo string
	err := s.db.QueryRow(
		`SELECT status, risk_status, merchant_order_no FROM crypto_order_deposits WHERE id = ?`,
		depositID,
	).Scan(&curStatus, &riskStatus, &merchantNo)
	if err != nil {
		return CryptoOrder{}, false, err
	}
	now := time.Now().Unix()
	nextStatus := curStatus
	if curStatus == "detected" && confs >= reqConfs {
		if riskStatus == "allow" {
			nextStatus = "confirmed"
		} else {
			nextStatus = "risk_blocked"
		}
	}
	_, _ = s.db.Exec(
		`UPDATE crypto_order_deposits
		 SET confirmations = CASE WHEN ? > confirmations THEN ? ELSE confirmations END,
		     required_confirmations = ?,
		     status = ?,
		     updated_at = ?
		 WHERE id = ?`,
		int64(confs), int64(confs), int64(reqConfs), nextStatus, now, depositID,
	)
	_, _ = s.db.Exec(
		`UPDATE crypto_orders
		 SET confirmations = CASE WHEN ? > confirmations THEN ? ELSE confirmations END,
		     required_confirmations = ?
		 WHERE order_id = ? AND status != 'paid'`,
		int64(confs), int64(confs), int64(reqConfs), orderID,
	)
	ord, ok := s.getOrderByMerchantNoLocked(merchantNo)
	if !ok {
		return CryptoOrder{}, false, nil
	}
	shouldSettle := autoSettle || ord.Mode == string(ModeSingleWallet) || ord.Status == "paid"
	updated, justPaid := s.recomputeOrderProgressLocked(merchantNo, shouldSettle, now)
	return updated, justPaid, nil
}

// 【功能】将单笔检出存款标记为链上回滚或重组失效并重算订单累计进度
func (s *Store) MarkDepositFailed(depositID int64, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	var merchantNo string
	_ = s.db.QueryRow(`SELECT merchant_order_no FROM crypto_order_deposits WHERE id = ?`, depositID).Scan(&merchantNo)
	_, _ = s.db.Exec(
		`UPDATE crypto_order_deposits SET status = 'failed', sweep_status = 'skipped', risk_reason = ?, updated_at = ? WHERE id = ?`,
		reason, now, depositID,
	)
	if merchantNo != "" {
		s.recomputeOrderProgressLocked(merchantNo, false, now)
	}
}

// 【功能】点击确认结算/归集时校验累计已确认金额是否满足订单应付金额（多付提示退差、少付提示补差）
func (s *Store) ConfirmOrderSettlement(merchantOrderNo string) (CryptoOrder, SettlementCheckResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.getOrderByMerchantNoLocked(merchantOrderNo); !ok {
		return CryptoOrder{}, SettlementCheckResult{}, os.ErrNotExist
	}
	now := time.Now().Unix()
	updated, justPaid := s.recomputeOrderProgressLocked(merchantOrderNo, true, now)

	confirmedCount := 0
	confirmingCount := 0
	riskBlockedCount := 0
	type bucketAgg struct {
		chainID     int64
		network     string
		tokenSymbol string
		total       decimal.Decimal
	}
	bucketMap := make(map[string]*bucketAgg)
	var bucketOrder []string
	for _, dep := range updated.Deposits {
		if dep.RiskStatus != "allow" || dep.Status == "risk_blocked" {
			riskBlockedCount++
			continue
		}
		if dep.Status == "confirmed" || dep.Status == "settled" {
			confirmedCount++
		} else if dep.Status == "detected" {
			confirmingCount++
		}
		if dep.Status == "confirmed" || dep.Status == "detected" {
			amt, err := decimal.NewFromString(dep.AmountUSD)
			if err == nil && amt.IsPositive() {
				key := fmt.Sprintf("%d:%s", dep.ChainID, strings.ToUpper(dep.TokenSymbol))
				b, ok := bucketMap[key]
				if !ok {
					b = &bucketAgg{chainID: dep.ChainID, network: dep.Network, tokenSymbol: dep.TokenSymbol, total: decimal.Zero}
					bucketMap[key] = b
					bucketOrder = append(bucketOrder, key)
				}
				b.total = b.total.Add(amt)
			}
		}
	}

	var belowList []BelowThresholdChainInfo
	if updated.Mode == string(ModeHDXPub) {
		for _, k := range bucketOrder {
			b := bucketMap[k]
			if ch, ok := FindBuiltinChain(b.chainID); ok && ch.MinSweepUSD != "" {
				if minSweep, err := decimal.NewFromString(ch.MinSweepUSD); err == nil && b.total.LessThan(minSweep) {
					belowList = append(belowList, BelowThresholdChainInfo{
						ChainID:        b.chainID,
						Network:        b.network,
						TokenSymbol:    b.tokenSymbol,
						AccumulatedUSD: b.total.StringFixed(2),
						MinSweepUSD:    minSweep.StringFixed(2),
					})
				}
			}
		}
	}

	overpaidDec, _ := decimal.NewFromString(updated.OverpaidUSD)
	confirmedDec, _ := decimal.NewFromString(updated.ConfirmedTotalUSD)
	unconfirmedDec, _ := decimal.NewFromString(updated.UnconfirmedTotalUSD)
	detectedDec, _ := decimal.NewFromString(updated.DetectedTotalUSD)

	outcome := "awaiting_transfer"
	enough := updated.Status == "paid"
	if enough {
		if overpaidDec.GreaterThan(decimal.RequireFromString(SettlementToleranceUSD)) {
			outcome = "paid_overpaid"
		} else {
			outcome = "paid"
		}
	} else if confirmingCount > 0 && unconfirmedDec.IsPositive() {
		outcome = "confirming"
	} else if confirmedDec.IsPositive() || (len(belowList) > 0 && detectedDec.IsPositive()) {
		outcome = "underpaid"
	} else if riskBlockedCount > 0 {
		outcome = "risk_blocked"
	}

	res := SettlementCheckResult{
		Outcome:           outcome,
		Enough:            enough,
		JustPaid:          justPaid,
		BaseAmountUSD:     updated.BaseAmountUSD,
		DetectedTotalUSD:  updated.DetectedTotalUSD,
		ConfirmedTotalUSD: updated.ConfirmedTotalUSD,
		UnconfirmedUSD:    updated.UnconfirmedTotalUSD,
		ShortfallUSD:      updated.ShortfallUSD,
		OverpaidUSD:       updated.OverpaidUSD,
		ConfirmedCount:    confirmedCount,
		ConfirmingCount:   confirmingCount,
		RiskBlockedCount:  riskBlockedCount,
		BelowThreshold:    belowList,
		Deposits:          updated.Deposits,
	}
	return updated, res, nil
}

// 【功能】对确认完毕已满 15 秒且累计金额已达标的订单执行自动兜底结算（防止用户关页未点确认按钮）
func (s *Store) AutoSettleMatureReadyOrders(minQuietSeconds int64) []CryptoOrder {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().Unix()
	rows, err := s.db.Query(
		`SELECT merchant_order_no FROM crypto_orders
		 WHERE status IN ('pending', 'confirming', 'underpaid')`,
	)
	if err != nil {
		return nil
	}
	var merchantNos []string
	for rows.Next() {
		var m string
		if rows.Scan(&m) == nil {
			merchantNos = append(merchantNos, m)
		}
	}
	_ = rows.Close()

	var newlyPaid []CryptoOrder
	for _, m := range merchantNos {
		ord, ok := s.getOrderByMerchantNoLocked(m)
		if !ok || len(ord.Deposits) == 0 {
			continue
		}
		baseUSD, _ := decimal.NewFromString(ord.BaseAmountUSD)
		confirmedUSD, _ := decimal.NewFromString(ord.ConfirmedTotalUSD)
		unconfirmedUSD, _ := decimal.NewFromString(ord.UnconfirmedTotalUSD)
		tol := decimal.RequireFromString(SettlementToleranceUSD)
		if unconfirmedUSD.IsPositive() || confirmedUSD.Add(tol).LessThan(baseUSD) {
			continue
		}
		var latestDepositUpdate int64
		for _, dep := range ord.Deposits {
			if dep.UpdatedAt > latestDepositUpdate {
				latestDepositUpdate = dep.UpdatedAt
			}
		}
		if minQuietSeconds > 0 && now-latestDepositUpdate < minQuietSeconds {
			continue
		}
		updated, justPaid := s.recomputeOrderProgressLocked(m, true, now)
		if justPaid {
			newlyPaid = append(newlyPaid, updated)
		}
	}
	return newlyPaid
}

// 【功能】内部汇总订单全部多链分笔存款并根据 allowSettle 决定进入 confirming / underpaid / paid 状态及触发归集
func (s *Store) recomputeOrderProgressLocked(merchantOrderNo string, allowSettle bool, now int64) (CryptoOrder, bool) {
	ord, ok := s.getOrderByMerchantNoLocked(merchantOrderNo)
	if !ok {
		return CryptoOrder{}, false
	}

	baseUSD, _ := decimal.NewFromString(ord.BaseAmountUSD)
	confirmedUSD, _ := decimal.NewFromString(ord.ConfirmedTotalUSD)
	unconfirmedUSD, _ := decimal.NewFromString(ord.UnconfirmedTotalUSD)
	tol := decimal.RequireFromString(SettlementToleranceUSD)

	hasRiskOnly := len(ord.Deposits) > 0 && confirmedUSD.IsZero() && unconfirmedUSD.IsZero()
	isEnough := confirmedUSD.Add(tol).GreaterThanOrEqual(baseUSD)
	overpaid := confirmedUSD.Sub(baseUSD)
	if overpaid.LessThanOrEqual(tol) {
		overpaid = decimal.Zero
	}
	overpaidStr := overpaid.Round(2).StringFixed(2)

	if ord.Status == "paid" {
		if confirmedUSD.IsPositive() {
			paidStr := formatCleanUSD(confirmedUSD)
			sweepSt := ord.SweepStatus
			if ord.Mode == string(ModeHDXPub) {
				_, _ = s.db.Exec(
					`UPDATE crypto_order_deposits
					 SET status = 'settled',
					     sweep_status = CASE WHEN sweep_status = 'pending' THEN 'ready_to_sweep' ELSE sweep_status END,
					     updated_at = ?
					 WHERE order_id = ? AND status = 'confirmed' AND risk_status = 'allow'`,
					now, ord.OrderID,
				)
				if sweepSt == "" || sweepSt == "awaiting_deposit" || sweepSt == "swept" {
					sweepSt = "ready_to_sweep"
				}
			}
			_, _ = s.db.Exec(
				`UPDATE crypto_orders SET paid_amount_usd = ?, overpaid_usd = ?, sweep_status = ?, updated_at = ? WHERE order_id = ?`,
				paidStr, overpaidStr, sweepSt, now, ord.OrderID,
			)
			refreshed, _ := s.getOrderByMerchantNoLocked(merchantOrderNo)
			return refreshed, false
		}
		return ord, false
	}

	if allowSettle && isEnough {
		paidStr := formatCleanUSD(confirmedUSD)
		sweepSt := ord.SweepStatus
		if ord.Mode == string(ModeHDXPub) {
			sweepSt = "ready_to_sweep"
			_, _ = s.db.Exec(
				`UPDATE crypto_order_deposits
				 SET status = 'settled',
				     sweep_status = CASE WHEN sweep_status = 'pending' THEN 'ready_to_sweep' ELSE sweep_status END,
				     updated_at = ?
				 WHERE order_id = ? AND status IN ('confirmed', 'settled') AND risk_status = 'allow'`,
				now, ord.OrderID,
			)
		}
		_, _ = s.db.Exec(
			`UPDATE crypto_orders
			 SET status = 'paid', paid_amount_usd = ?, overpaid_usd = ?, sweep_status = ?, paid_at = ?, updated_at = ?
			 WHERE order_id = ?`,
			paidStr, overpaidStr, sweepSt, now, now, ord.OrderID,
		)
		refreshed, _ := s.getOrderByMerchantNoLocked(merchantOrderNo)
		return refreshed, true
	}

	nextStatus := ord.Status
	if unconfirmedUSD.IsPositive() {
		nextStatus = "confirming"
	} else if confirmedUSD.IsPositive() {
		if isEnough {
			nextStatus = "confirming"
		} else {
			nextStatus = "underpaid"
		}
	} else if hasRiskOnly {
		nextStatus = "risk_blocked"
	} else if ord.Status != "expired" {
		nextStatus = "pending"
	}

	paidPreview := ""
	if confirmedUSD.IsPositive() {
		paidPreview = formatCleanUSD(confirmedUSD)
	}
	_, _ = s.db.Exec(
		`UPDATE crypto_orders SET status = ?, paid_amount_usd = ?, overpaid_usd = ?, updated_at = ? WHERE order_id = ?`,
		nextStatus, paidPreview, overpaidStr, now, ord.OrderID,
	)
	refreshed, _ := s.getOrderByMerchantNoLocked(merchantOrderNo)
	return refreshed, false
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
		        from_address, paid_amount_usd, overpaid_usd, confirmations, required_confirmations,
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
	for i := range out {
		s.populateOrderDepositsLocked(&out[i])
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

type SweepTargetBucket struct {
	OrderID          string
	MerchantOrderNo  string
	NotifyURL        string
	DerivationIndex  int
	DepositAddress   string
	ChainID          int64
	Network          string
	TokenSymbol      string
	TokenAddress     string
	TotalUSD         string
	SweepStatus      string
	SweepTxHash      string
	GasTopupTxHash   string
	GasQuoteMeta     string
	GasTopupAttempts int
}

// 【功能】按（子地址 + 链 + 代币合约）维度聚合所有已达标结算待归集或归集在途的 HD 多链收款桶
func (s *Store) ListSweepableBuckets() ([]SweepTargetBucket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	retryCutoff := time.Now().Unix() - 60
	_, _ = s.db.Exec(
		`UPDATE crypto_order_deposits
		 SET sweep_status = 'ready_to_sweep',
		     gas_topup_tx_hash = '',
		     gas_quote_meta = '',
		     gas_topup_attempts = CASE WHEN gas_topup_attempts >= 5 THEN 0 ELSE gas_topup_attempts END,
		     last_error = '',
		     updated_at = ?
		 WHERE status = 'settled'
		   AND risk_status = 'allow'
		   AND sweep_status = 'sweep_failed'
		   AND updated_at <= ?`,
		time.Now().Unix(), retryCutoff,
	)

	rows, err := s.db.Query(
		`SELECT d.order_id, d.merchant_order_no, COALESCE(o.notify_url, ''), d.derivation_index, d.deposit_address,
		        d.chain_id, d.network, d.token_symbol, d.token_address,
		        SUM(CAST(d.amount_usd AS REAL)),
		        MAX(d.sweep_status), MAX(d.sweep_tx_hash), MAX(d.gas_topup_tx_hash), MAX(d.gas_quote_meta), MAX(d.gas_topup_attempts)
		 FROM crypto_order_deposits d
		 LEFT JOIN crypto_orders o ON o.order_id = d.order_id
		 WHERE d.derivation_index >= 0
		   AND d.risk_status = 'allow'
		   AND d.status = 'settled'
		   AND d.sweep_status IN ('ready_to_sweep', 'gas_topped_up', 'sweeping_gas', 'sweeping_transfer')
		 GROUP BY d.order_id, d.chain_id, LOWER(d.token_address)
		 ORDER BY CASE WHEN MAX(d.sweep_status) IN ('sweeping_gas', 'gas_topped_up', 'sweeping_transfer') THEN 0 ELSE 1 END, MIN(d.updated_at) ASC`,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SweepTargetBucket
	for rows.Next() {
		var b SweepTargetBucket
		var sumFloat float64
		if err := rows.Scan(
			&b.OrderID, &b.MerchantOrderNo, &b.NotifyURL, &b.DerivationIndex, &b.DepositAddress,
			&b.ChainID, &b.Network, &b.TokenSymbol, &b.TokenAddress,
			&sumFloat,
			&b.SweepStatus, &b.SweepTxHash, &b.GasTopupTxHash, &b.GasQuoteMeta, &b.GasTopupAttempts,
		); err == nil {
			b.TotalUSD = decimal.NewFromFloat(sumFloat).Round(2).StringFixed(2)
			out = append(out, b)
		}
	}
	return out, nil
}

type BucketSweepUpdate struct {
	SweepStatus    string
	SweepTxHash    string
	GasTopupTxHash string
	GasQuoteMeta   string
	LastError      string
	IncGasAttempt  bool
	ClearGasMeta   bool
}

// 【功能】更新指定（订单 + 链 + 代币合约）收款桶的同链/跨链补 Gas 或归集完成状态并同步父订单归集总状态
func (s *Store) UpdateBucketSweepDetail(orderID string, chainID int64, tokenAddress string, upd BucketSweepUpdate) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	inc := 0
	if upd.IncGasAttempt {
		inc = 1
	}
	clearMeta := 0
	if upd.ClearGasMeta {
		clearMeta = 1
	}
	_, _ = s.db.Exec(
		`UPDATE crypto_order_deposits
		 SET sweep_status = ?,
		     sweep_tx_hash = CASE WHEN ? != '' THEN ? ELSE sweep_tx_hash END,
		     gas_topup_tx_hash = CASE WHEN ? = 1 THEN '' WHEN ? != '' THEN ? ELSE gas_topup_tx_hash END,
		     gas_quote_meta = CASE WHEN ? = 1 THEN '' WHEN ? != '' THEN ? ELSE gas_quote_meta END,
		     last_error = ?,
		     gas_topup_attempts = gas_topup_attempts + ?,
		     updated_at = ?
		 WHERE order_id = ? AND chain_id = ? AND LOWER(token_address) = LOWER(?)
		   AND status = 'settled' AND sweep_status != 'swept'`,
		upd.SweepStatus,
		upd.SweepTxHash, upd.SweepTxHash,
		clearMeta, upd.GasTopupTxHash, upd.GasTopupTxHash,
		clearMeta, upd.GasQuoteMeta, upd.GasQuoteMeta,
		upd.LastError,
		inc, now, orderID, chainID, tokenAddress,
	)

	var remaining int
	_ = s.db.QueryRow(
		`SELECT COUNT(*) FROM crypto_order_deposits
		 WHERE order_id = ? AND status = 'settled' AND risk_status = 'allow' AND sweep_status != 'swept'`,
		orderID,
	).Scan(&remaining)

	orderSweep := upd.SweepStatus
	if remaining == 0 && upd.SweepStatus == "swept" {
		orderSweep = "swept"
	} else if remaining > 0 && upd.SweepStatus == "swept" {
		orderSweep = "ready_to_sweep"
	}
	_, _ = s.db.Exec(
		`UPDATE crypto_orders
		 SET sweep_status = ?,
		     sweep_tx_hash = CASE WHEN ? != '' THEN ? ELSE sweep_tx_hash END,
		     gas_topup_attempts = gas_topup_attempts + ?,
		     updated_at = ?
		 WHERE order_id = ?`,
		orderSweep, upd.SweepTxHash, upd.SweepTxHash, inc, now, orderID,
	)
}

// 【功能】兼容简版收款桶归集状态更新入口
func (s *Store) UpdateBucketSweepState(orderID string, chainID int64, tokenAddress, sweepStatus, sweepTxHash string, incGasAttempt bool) {
	s.UpdateBucketSweepDetail(orderID, chainID, tokenAddress, BucketSweepUpdate{
		SweepStatus:   sweepStatus,
		SweepTxHash:   sweepTxHash,
		IncGasAttempt: incGasAttempt,
	})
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
	var confs, reqConfs int64
	err := row.Scan(
		&o.OrderID, &o.MerchantOrderNo, &o.Mode, &o.DerivationIndex, &o.DepositAddress,
		&o.BaseAmountUSD, &o.PayAmountUSD, &o.AmountCNY, &o.NotifyURL, &o.Status,
		&o.DetectedChainID, &o.DetectedNetwork, &o.DetectedToken, &o.TxHash, &o.LogIndex,
		&o.FromAddress, &o.PaidAmountUSD, &o.OverpaidUSD, &confs, &reqConfs,
		&o.ExplorerURL, &delivered, &o.WebhookAttempts, &o.SweepStatus,
		&o.SweepTxHash, &o.GasTopupAttempts, &o.ExpiresAt, &o.PaidAt, &o.CreatedAt, &o.UpdatedAt,
	)
	if err != nil {
		return CryptoOrder{}, false
	}
	if confs > 0 {
		o.Confirmations = uint64(confs)
	}
	if reqConfs > 0 {
		o.RequiredConfirmations = uint64(reqConfs)
	}
	o.WebhookDelivered = delivered == 1
	return o, true
}

// 【功能】扫描多行游标当前行为 CryptoOrder 对象
func scanOrderRows(rows *sql.Rows) (CryptoOrder, bool) {
	var o CryptoOrder
	var delivered int
	var confs, reqConfs int64
	err := rows.Scan(
		&o.OrderID, &o.MerchantOrderNo, &o.Mode, &o.DerivationIndex, &o.DepositAddress,
		&o.BaseAmountUSD, &o.PayAmountUSD, &o.AmountCNY, &o.NotifyURL, &o.Status,
		&o.DetectedChainID, &o.DetectedNetwork, &o.DetectedToken, &o.TxHash, &o.LogIndex,
		&o.FromAddress, &o.PaidAmountUSD, &o.OverpaidUSD, &confs, &reqConfs,
		&o.ExplorerURL, &delivered, &o.WebhookAttempts, &o.SweepStatus,
		&o.SweepTxHash, &o.GasTopupAttempts, &o.ExpiresAt, &o.PaidAt, &o.CreatedAt, &o.UpdatedAt,
	)
	if err != nil {
		return CryptoOrder{}, false
	}
	if confs > 0 {
		o.Confirmations = uint64(confs)
	}
	if reqConfs > 0 {
		o.RequiredConfirmations = uint64(reqConfs)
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
