package gateway

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WhiteKnightK/evm-crypto-hook/internal/gasbridge"
	"github.com/WhiteKnightK/evm-crypto-hook/internal/hdwallet"
	"github.com/ethereum/go-ethereum/common"
	"github.com/shopspring/decimal"
)

type AdminChainGasStatus struct {
	ChainID           int64  `json:"chain_id"`
	Network           string `json:"network"`
	Name              string `json:"name"`
	NativeSymbol      string `json:"native_symbol"`
	HotWalletAddress  string `json:"hot_wallet_address"`
	NativeBalanceWei  string `json:"native_balance_wei"`
	NativeBalanceText string `json:"native_balance_text"`
	IsPrimaryPool     bool   `json:"is_primary_pool"`
	LowGasWarning     bool   `json:"low_gas_warning"`
	TreasuryAddress   string `json:"treasury_address"`
	ExplorerURL       string `json:"explorer_url"`
	Error             string `json:"error,omitempty"`
}

type AdminTreasuryStatus struct {
	Address          string `json:"address"`
	BaseUSDCBalance  string `json:"base_usdc_balance"`
	BaseUSDTBalance  string `json:"base_usdt_balance"`
	BaseETHBalance   string `json:"base_eth_balance"`
	ExplorerURL      string `json:"explorer_url"`
}

type AdminHotWalletOverview struct {
	Address         string                `json:"address"`
	KeystoreLoaded  bool                  `json:"keystore_loaded"`
	BaseETHBalance  string                `json:"base_eth_balance"`
	BaseUSDCBalance string                `json:"base_usdc_balance"`
	LowGasWarning   bool                  `json:"low_gas_warning"`
	ExplorerURL     string                `json:"explorer_url"`
	Chains          []AdminChainGasStatus `json:"chains"`
}

type AdminWalletStats struct {
	TotalAddresses      int    `json:"total_addresses"`
	NonZeroAddresses    int    `json:"non_zero_addresses"`
	TotalUncollectedUSD string `json:"total_uncollected_usd"`
	TotalRiskHeldUSD    string `json:"total_risk_held_usd"`
	TotalSweptUSD       string `json:"total_swept_usd"`
	TotalPaidUSD        string `json:"total_paid_usd"`
	TotalOverpaidUSD    string `json:"total_overpaid_usd"`
	OverpaidOrdersCount int    `json:"overpaid_orders_count"`
	PendingSweepCount   int    `json:"pending_sweep_count"`
}

type AdminChildWalletSummary struct {
	OrderID              string `json:"order_id"`
	MerchantOrderNo      string `json:"merchant_order_no"`
	OrderStatus          string `json:"order_status"`
	DerivationIndex      int    `json:"derivation_index"`
	DepositAddress       string `json:"deposit_address"`
	BaseAmountUSD        string `json:"base_amount_usd"`
	PaidAmountUSD        string `json:"paid_amount_usd"`
	OverpaidUSD          string `json:"overpaid_usd"`
	UncollectedUSD       string `json:"uncollected_usd"`
	RiskHeldUSD          string `json:"risk_held_usd"`
	SweptUSD             string `json:"swept_usd"`
	DepositCount         int    `json:"deposit_count"`
	PendingSweepCount    int    `json:"pending_sweep_count"`
	UncollectedBreakdown string `json:"uncollected_breakdown"`
	CreatedAt            int64  `json:"created_at"`
	PaidAt               int64  `json:"paid_at"`
}

type AdminDepositLedgerRow struct {
	ID                    int64  `json:"id"`
	OrderID               string `json:"order_id"`
	MerchantOrderNo       string `json:"merchant_order_no"`
	OrderStatus           string `json:"order_status"`
	OrderBaseAmountUSD    string `json:"order_base_amount_usd"`
	OrderOverpaidUSD      string `json:"order_overpaid_usd"`
	DerivationIndex       int    `json:"derivation_index"`
	DepositAddress        string `json:"deposit_address"`
	ChainID               int64  `json:"chain_id"`
	Network               string `json:"network"`
	TokenSymbol           string `json:"token_symbol"`
	TokenAddress          string `json:"token_address"`
	FromAddress           string `json:"from_address"`
	TxHash                string `json:"tx_hash"`
	Confirmations         uint64 `json:"confirmations"`
	RequiredConfirmations uint64 `json:"required_confirmations"`
	AmountUSD             string `json:"amount_usd"`
	Status                string `json:"status"`
	RiskStatus            string `json:"risk_status"`
	RiskReason            string `json:"risk_reason,omitempty"`
	SweepStatus           string `json:"sweep_status"`
	SweepTxHash           string `json:"sweep_tx_hash,omitempty"`
	GasTopupTxHash        string `json:"gas_topup_tx_hash,omitempty"`
	GasTopupAttempts      int    `json:"gas_topup_attempts"`
	LastError             string `json:"last_error,omitempty"`
	ExplorerURL           string `json:"explorer_url,omitempty"`
	CreatedAt             int64  `json:"created_at"`
	UpdatedAt             int64  `json:"updated_at"`
}

type ChainAssetBalanceView struct {
	ChainID       int64  `json:"chain_id"`
	Network       string `json:"network"`
	Name          string `json:"name"`
	TokenSymbol   string `json:"token_symbol"`
	TokenBalance  string `json:"token_balance"`
	NativeSymbol  string `json:"native_symbol"`
	NativeBalance string `json:"native_balance"`
}

type AdminLiveChildWalletHit struct {
	MerchantOrderNo string                  `json:"merchant_order_no"`
	OrderStatus     string                  `json:"order_status"`
	DerivationIndex int                     `json:"derivation_index"`
	DepositAddress  string                  `json:"deposit_address"`
	TotalLiveUSD    string                  `json:"total_live_usd"`
	Assets          []ChainAssetBalanceView `json:"assets"`
}

type AdminGasReclaimItem struct {
	ChainID         int64  `json:"chain_id"`
	Network         string `json:"network"`
	NativeSymbol    string `json:"native_symbol"`
	DerivationIndex int    `json:"derivation_index"`
	ChildAddress    string `json:"child_address"`
	ReclaimedText   string `json:"reclaimed_text"`
	TxHash          string `json:"tx_hash"`
}

// 【功能】根据交易浏览器前缀推导对应链的地址浏览器链接
func explorerAddressURL(chain ChainSpec, addr string) string {
	if addr == "" {
		return ""
	}
	base := strings.TrimSpace(chain.ExplorerTxURL)
	if idx := strings.Index(base, "/tx/"); idx > 0 {
		return base[:idx] + "/address/" + addr
	}
	return "https://basescan.org/address/" + addr
}

// 【功能】聚合管理端所需的子钱包统计、未归集明细及最近扫码入账与归集流水
func (s *Store) BuildAdminWalletDBSnapshot(limit int, search string, onlyNonZero bool) (AdminWalletStats, []AdminChildWalletSummary, []AdminDepositLedgerRow, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if limit <= 0 || limit > 300 {
		limit = 150
	}
	q := strings.ToLower(strings.TrimSpace(search))

	var stats AdminWalletStats
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM crypto_orders WHERE derivation_index >= 0`).Scan(&stats.TotalAddresses)

	var paidSum, overpaidSum float64
	_ = s.db.QueryRow(
		`SELECT COALESCE(SUM(CAST(CASE WHEN paid_amount_usd != '' THEN paid_amount_usd ELSE '0' END AS REAL)), 0),
		        COALESCE(SUM(CAST(CASE WHEN CAST(overpaid_usd AS REAL) > 0.01 THEN overpaid_usd ELSE '0' END AS REAL)), 0),
		        COALESCE(SUM(CASE WHEN CAST(overpaid_usd AS REAL) > 0.01 THEN 1 ELSE 0 END), 0)
		 FROM crypto_orders WHERE status = 'paid'`,
	).Scan(&paidSum, &overpaidSum, &stats.OverpaidOrdersCount)
	stats.TotalPaidUSD = decimal.NewFromFloat(paidSum).Round(2).StringFixed(2)
	stats.TotalOverpaidUSD = decimal.NewFromFloat(overpaidSum).Round(2).StringFixed(2)

	var uncollectedSum, riskSum, sweptSum float64
	_ = s.db.QueryRow(
		`SELECT
			COALESCE(SUM(CASE WHEN risk_status = 'allow' AND status IN ('detected', 'confirmed', 'settled') AND sweep_status != 'swept' THEN CAST(amount_usd AS REAL) ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN (risk_status != 'allow' OR status = 'risk_blocked') AND status != 'failed' THEN CAST(amount_usd AS REAL) ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN sweep_status = 'swept' THEN CAST(amount_usd AS REAL) ELSE 0 END), 0)
		 FROM crypto_order_deposits`,
	).Scan(&uncollectedSum, &riskSum, &sweptSum)
	stats.TotalUncollectedUSD = decimal.NewFromFloat(uncollectedSum).Round(2).StringFixed(2)
	stats.TotalRiskHeldUSD = decimal.NewFromFloat(riskSum).Round(2).StringFixed(2)
	stats.TotalSweptUSD = decimal.NewFromFloat(sweptSum).Round(2).StringFixed(2)

	_ = s.db.QueryRow(
		`SELECT COUNT(*) FROM (
			SELECT order_id FROM crypto_order_deposits
			WHERE derivation_index >= 0 AND risk_status = 'allow' AND status = 'settled'
			  AND sweep_status IN ('ready_to_sweep', 'gas_topped_up', 'sweeping_gas', 'sweeping_transfer', 'sweep_failed')
			GROUP BY order_id, chain_id, LOWER(token_address)
		)`,
	).Scan(&stats.PendingSweepCount)

	type childAcc struct {
		summary     AdminChildWalletSummary
		uncolF      float64
		riskF       float64
		sweptF      float64
		bucketParts map[string]float64
		bucketOrder []string
	}
	childMap := make(map[string]*childAcc)
	var orderIDs []string

	ordRows, err := s.db.Query(
		`SELECT order_id, merchant_order_no, status, derivation_index, deposit_address,
		        base_amount_usd, paid_amount_usd, overpaid_usd, created_at, paid_at
		 FROM crypto_orders
		 WHERE derivation_index >= 0
		 ORDER BY derivation_index DESC`,
	)
	if err != nil {
		return stats, nil, nil, err
	}
	for ordRows.Next() {
		var item AdminChildWalletSummary
		if err := ordRows.Scan(
			&item.OrderID, &item.MerchantOrderNo, &item.OrderStatus, &item.DerivationIndex, &item.DepositAddress,
			&item.BaseAmountUSD, &item.PaidAmountUSD, &item.OverpaidUSD, &item.CreatedAt, &item.PaidAt,
		); err == nil {
			childMap[item.OrderID] = &childAcc{
				summary:     item,
				bucketParts: make(map[string]float64),
			}
			orderIDs = append(orderIDs, item.OrderID)
		}
	}
	_ = ordRows.Close()

	depAggRows, err := s.db.Query(
		`SELECT order_id, network, token_symbol, amount_usd, status, risk_status, sweep_status
		 FROM crypto_order_deposits
		 WHERE derivation_index >= 0 AND status != 'failed'
		 ORDER BY id ASC`,
	)
	if err == nil {
		for depAggRows.Next() {
			var oid, netName, sym, amtStr, st, rst, swst string
			if depAggRows.Scan(&oid, &netName, &sym, &amtStr, &st, &rst, &swst) != nil {
				continue
			}
			acc, ok := childMap[oid]
			if !ok {
				continue
			}
			amt, _ := strconv.ParseFloat(amtStr, 64)
			acc.summary.DepositCount++
			if rst != "allow" || st == "risk_blocked" {
				acc.riskF += amt
				key := strings.ToUpper(netName) + " " + sym + " (风控)"
				if _, seen := acc.bucketParts[key]; !seen {
					acc.bucketOrder = append(acc.bucketOrder, key)
				}
				acc.bucketParts[key] += amt
				continue
			}
			if swst == "swept" {
				acc.sweptF += amt
				continue
			}
			acc.uncolF += amt
			if st == "settled" {
				acc.summary.PendingSweepCount++
			}
			key := strings.ToUpper(netName) + " " + sym
			if _, seen := acc.bucketParts[key]; !seen {
				acc.bucketOrder = append(acc.bucketOrder, key)
			}
			acc.bucketParts[key] += amt
		}
		_ = depAggRows.Close()
	}

	var allChildren []AdminChildWalletSummary
	nonZeroCnt := 0
	for _, oid := range orderIDs {
		acc := childMap[oid]
		acc.summary.UncollectedUSD = decimal.NewFromFloat(acc.uncolF).Round(2).StringFixed(2)
		acc.summary.RiskHeldUSD = decimal.NewFromFloat(acc.riskF).Round(2).StringFixed(2)
		acc.summary.SweptUSD = decimal.NewFromFloat(acc.sweptF).Round(2).StringFixed(2)
		if acc.uncolF >= 0.01 || acc.riskF >= 0.01 {
			nonZeroCnt++
		}
		if len(acc.bucketOrder) > 0 {
			var parts []string
			for _, k := range acc.bucketOrder {
				parts = append(parts, fmt.Sprintf("%s $%.2f", k, acc.bucketParts[k]))
			}
			acc.summary.UncollectedBreakdown = strings.Join(parts, " · ")
		}
		if onlyNonZero && acc.uncolF < 0.01 && acc.riskF < 0.01 {
			continue
		}
		if q != "" {
			hay := strings.ToLower(fmt.Sprintf("%s %s %d %s", acc.summary.MerchantOrderNo, acc.summary.DepositAddress, acc.summary.DerivationIndex, acc.summary.UncollectedBreakdown))
			if !strings.Contains(hay, q) {
				continue
			}
		}
		allChildren = append(allChildren, acc.summary)
	}
	stats.NonZeroAddresses = nonZeroCnt

	sort.SliceStable(allChildren, func(i, j int) bool {
		ai, _ := strconv.ParseFloat(allChildren[i].UncollectedUSD, 64)
		ri, _ := strconv.ParseFloat(allChildren[i].RiskHeldUSD, 64)
		aj, _ := strconv.ParseFloat(allChildren[j].UncollectedUSD, 64)
		rj, _ := strconv.ParseFloat(allChildren[j].RiskHeldUSD, 64)
		ti := ai + ri
		tj := aj + rj
		if (ti >= 0.01) != (tj >= 0.01) {
			return ti >= 0.01
		}
		if ti >= 0.01 && tj >= 0.01 && ti != tj {
			return ti > tj
		}
		return allChildren[i].DerivationIndex > allChildren[j].DerivationIndex
	})
	if len(allChildren) > limit {
		allChildren = allChildren[:limit]
	}

	ledgerRows, err := s.db.Query(
		`SELECT d.id, d.order_id, d.merchant_order_no, COALESCE(o.status, ''), COALESCE(o.base_amount_usd, '0.00'), COALESCE(o.overpaid_usd, '0.00'),
		        d.derivation_index, d.deposit_address, d.chain_id, d.network, d.token_symbol, d.token_address,
		        d.from_address, d.tx_hash, d.confirmations, d.required_confirmations, d.amount_usd,
		        d.status, d.risk_status, d.risk_reason, d.sweep_status, d.sweep_tx_hash,
		        COALESCE(d.gas_topup_tx_hash, ''), d.gas_topup_attempts, COALESCE(d.last_error, ''),
		        d.explorer_url, d.created_at, d.updated_at
		 FROM crypto_order_deposits d
		 LEFT JOIN crypto_orders o ON o.order_id = d.order_id
		 ORDER BY d.id DESC
		 LIMIT ?`,
		limit,
	)
	if err != nil {
		return stats, allChildren, nil, err
	}
	defer ledgerRows.Close()

	var deposits []AdminDepositLedgerRow
	for ledgerRows.Next() {
		var row AdminDepositLedgerRow
		var confs, reqConfs int64
		if err := ledgerRows.Scan(
			&row.ID, &row.OrderID, &row.MerchantOrderNo, &row.OrderStatus, &row.OrderBaseAmountUSD, &row.OrderOverpaidUSD,
			&row.DerivationIndex, &row.DepositAddress, &row.ChainID, &row.Network, &row.TokenSymbol, &row.TokenAddress,
			&row.FromAddress, &row.TxHash, &confs, &reqConfs, &row.AmountUSD,
			&row.Status, &row.RiskStatus, &row.RiskReason, &row.SweepStatus, &row.SweepTxHash,
			&row.GasTopupTxHash, &row.GasTopupAttempts, &row.LastError,
			&row.ExplorerURL, &row.CreatedAt, &row.UpdatedAt,
		); err == nil {
			if confs > 0 {
				row.Confirmations = uint64(confs)
			}
			if reqConfs > 0 {
				row.RequiredConfirmations = uint64(reqConfs)
			}
			if q != "" {
				hay := strings.ToLower(fmt.Sprintf("%d %s %s %s %s %s %s", row.ID, row.MerchantOrderNo, row.DepositAddress, row.Network, row.TokenSymbol, row.TxHash, row.LastError))
				if !strings.Contains(hay, q) {
					continue
				}
			}
			deposits = append(deposits, row)
		}
	}

	return stats, allChildren, deposits, nil
}

// 【功能】列出所有已分配 HD 子钱包的订单记录供全量扫链与闲置 Gas 回收使用
func (s *Store) ListAllocatedHDOrders() ([]CryptoOrder, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.db.Query(
		`SELECT order_id, merchant_order_no, mode, derivation_index, deposit_address,
		        base_amount_usd, pay_amount_usd, amount_cny, notify_url, status,
		        detected_chain_id, detected_network, detected_token, tx_hash, log_index,
		        from_address, paid_amount_usd, overpaid_usd, confirmations, required_confirmations,
		        explorer_url, webhook_delivered, webhook_attempts, sweep_status,
		        sweep_tx_hash, gas_topup_attempts, expires_at, paid_at, created_at, updated_at
		 FROM crypto_orders
		 WHERE derivation_index >= 0 AND mode = 'hd_xpub'
		 ORDER BY derivation_index DESC`,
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

// 【功能】按派生序号查找对应的 HD 订单记录
func (s *Store) GetOrderByDerivationIndex(derivationIndex int) (CryptoOrder, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	row := s.db.QueryRow(
		`SELECT order_id, merchant_order_no, mode, derivation_index, deposit_address,
		        base_amount_usd, pay_amount_usd, amount_cny, notify_url, status,
		        detected_chain_id, detected_network, detected_token, tx_hash, log_index,
		        from_address, paid_amount_usd, overpaid_usd, confirmations, required_confirmations,
		        explorer_url, webhook_delivered, webhook_attempts, sweep_status,
		        sweep_tx_hash, gas_topup_attempts, expires_at, paid_at, created_at, updated_at
		 FROM crypto_orders
		 WHERE derivation_index = ?
		 LIMIT 1`,
		derivationIndex,
	)
	ord, ok := scanOrderRow(row)
	if !ok {
		return CryptoOrder{}, false
	}
	s.populateOrderDepositsLocked(&ord)
	return ord, true
}

// 【功能】管理端重置失败或卡住的存款归集状态，或对滞留少付子钱包执行强制归集（force=true）
func (s *Store) AdminRetryDepositSweep(depositID int64, force bool) (CryptoOrder, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var orderID, merchantNo, tokenAddr, status, riskStatus, sweepStatus string
	var chainID int64
	var derivIdx int
	err := s.db.QueryRow(
		`SELECT order_id, merchant_order_no, chain_id, token_address, derivation_index, status, risk_status, sweep_status
		 FROM crypto_order_deposits WHERE id = ?`,
		depositID,
	).Scan(&orderID, &merchantNo, &chainID, &tokenAddr, &derivIdx, &status, &riskStatus, &sweepStatus)
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, os.ErrNotExist) || orderID == "" {
		return CryptoOrder{}, os.ErrNotExist
	}
	if err != nil {
		return CryptoOrder{}, err
	}
	if derivIdx < 0 {
		return CryptoOrder{}, errors.New("deposit is not on an HD child address")
	}
	if riskStatus != "allow" {
		return CryptoOrder{}, errors.New("risk-held deposit must be approved before sweeping")
	}
	if sweepStatus == "swept" {
		return CryptoOrder{}, errors.New("deposit has already been swept")
	}
	if status != "settled" && !force {
		return CryptoOrder{}, errors.New("order has not reached full settlement yet; enable force sweep to sweep partial funds")
	}

	now := time.Now().Unix()
	nextStatus := status
	if force && (status == "confirmed" || status == "detected") {
		nextStatus = "settled"
	}
	_, err = s.db.Exec(
		`UPDATE crypto_order_deposits
		 SET status = ?,
		     sweep_status = 'ready_to_sweep',
		     gas_topup_tx_hash = '',
		     gas_quote_meta = '',
		     gas_topup_attempts = CASE WHEN gas_topup_attempts >= 5 THEN 0 ELSE gas_topup_attempts END,
		     last_error = '',
		     updated_at = ?
		 WHERE order_id = ? AND chain_id = ? AND LOWER(token_address) = LOWER(?)
		   AND risk_status = 'allow' AND sweep_status != 'swept'`,
		nextStatus, now, orderID, chainID, tokenAddr,
	)
	if err != nil {
		return CryptoOrder{}, err
	}
	_, _ = s.db.Exec(
		`UPDATE crypto_orders SET sweep_status = 'ready_to_sweep', updated_at = ? WHERE order_id = ?`,
		now, orderID,
	)
	ord, _ := s.getOrderByMerchantNoLocked(merchantNo)
	return ord, nil
}

// 【功能】管理端对风控扣留的存款记录执行人工放行（allow）或永久拦截（block）
func (s *Store) AdminResolveDepositRisk(depositID int64, action, note string) (CryptoOrder, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var merchantNo, curStatus string
	var confs, reqConfs int64
	err := s.db.QueryRow(
		`SELECT merchant_order_no, status, confirmations, required_confirmations
		 FROM crypto_order_deposits WHERE id = ?`,
		depositID,
	).Scan(&merchantNo, &curStatus, &confs, &reqConfs)
	if err != nil || merchantNo == "" {
		return CryptoOrder{}, false, os.ErrNotExist
	}

	now := time.Now().Unix()
	act := strings.ToLower(strings.TrimSpace(action))
	switch act {
	case "allow":
		nextStatus := "confirmed"
		if confs < reqConfs && curStatus == "detected" {
			nextStatus = "detected"
		}
		_, err = s.db.Exec(
			`UPDATE crypto_order_deposits
			 SET risk_status = 'allow',
			     risk_reason = '',
			     status = ?,
			     sweep_status = CASE WHEN sweep_status = 'blocked' THEN 'pending' ELSE sweep_status END,
			     last_error = '',
			     updated_at = ?
			 WHERE id = ?`,
			nextStatus, now, depositID,
		)
		if err != nil {
			return CryptoOrder{}, false, err
		}
		updated, justPaid := s.recomputeOrderProgressLocked(merchantNo, true, now)
		return updated, justPaid, nil
	case "block":
		reason := strings.TrimSpace(note)
		if reason == "" {
			reason = "blocked by admin"
		}
		_, err = s.db.Exec(
			`UPDATE crypto_order_deposits
			 SET risk_status = 'blocked',
			     risk_reason = ?,
			     status = 'risk_blocked',
			     sweep_status = 'blocked',
			     updated_at = ?
			 WHERE id = ?`,
			reason, now, depositID,
		)
		if err != nil {
			return CryptoOrder{}, false, err
		}
		updated, _ := s.recomputeOrderProgressLocked(merchantNo, false, now)
		return updated, false, nil
	default:
		return CryptoOrder{}, false, errors.New("action must be allow or block")
	}
}

// 【功能】并发查询主收款金库与自动归集热钱包在 8 条 EVM 链上的实时余额快照
func (e *Engine) InspectAdminWalletsLive(ctx context.Context, cfg RuntimeConfig) (AdminTreasuryStatus, AdminHotWalletOverview) {
	treasuryAddr := strings.TrimSpace(cfg.TreasuryAddress)
	hotAddr := e.HotGasWalletAddress()

	baseChain, _ := FindBuiltinChain(gasbridge.BaseChainID)
	treasury := AdminTreasuryStatus{
		Address:         treasuryAddr,
		BaseUSDCBalance: "0.00",
		BaseUSDTBalance: "0.00",
		BaseETHBalance:  "0.000000",
		ExplorerURL:     explorerAddressURL(baseChain, treasuryAddr),
	}
	hot := AdminHotWalletOverview{
		Address:         hotAddr,
		KeystoreLoaded:  e.KeystoreLoaded(),
		BaseETHBalance:  "0.000000",
		BaseUSDCBalance: "0.00",
		LowGasWarning:   hotAddr == "",
		ExplorerURL:     explorerAddressURL(baseChain, hotAddr),
	}

	chains := ResolveActiveChains(cfg.EnabledChains)
	chainStatuses := make([]AdminChainGasStatus, len(chains))
	var wg sync.WaitGroup

	for idx, ch := range chains {
		wg.Add(1)
		go func(i int, chain ChainSpec) {
			defer wg.Done()
			isPrimary := chain.ChainID == gasbridge.BaseChainID
			row := AdminChainGasStatus{
				ChainID:           chain.ChainID,
				Network:           chain.ID,
				Name:              chain.Name,
				NativeSymbol:      chain.NativeSymbol,
				HotWalletAddress:  hotAddr,
				NativeBalanceWei:  "0",
				NativeBalanceText: "0.0000",
				IsPrimaryPool:     isPrimary,
				LowGasWarning:     isPrimary && hotAddr == "",
				TreasuryAddress:   treasuryAddr,
				ExplorerURL:       explorerAddressURL(chain, hotAddr),
			}
			rctx, cancel := context.WithTimeout(ctx, 4*time.Second)
			defer cancel()

			client, _, fallbacks, err := e.dialHealthyReadClient(rctx, chain)
			if err != nil {
				row.Error = err.Error()
				chainStatuses[i] = row
				return
			}
			defer client.Close()

			if common.IsHexAddress(hotAddr) {
				if bal, bErr := client.BalanceAt(rctx, common.HexToAddress(hotAddr), nil); bErr == nil && bal != nil {
					row.NativeBalanceWei = bal.String()
					prec := int32(4)
					if isPrimary {
						prec = 6
					}
					row.NativeBalanceText = decimal.NewFromBigInt(bal, -18).StringFixed(prec)
					if isPrimary {
						row.LowGasWarning = bal.Cmp(big.NewInt(500_000_000_000_000)) < 0
					}
				}
			}

			if isPrimary {
				var queries []hdwallet.ERC20BalanceQuery
				var tags []string
				if common.IsHexAddress(treasuryAddr) {
					tOwner := common.HexToAddress(treasuryAddr)
					for _, tok := range chain.Tokens {
						queries = append(queries, hdwallet.ERC20BalanceQuery{
							Token: common.HexToAddress(tok.Address),
							Owner: tOwner,
						})
						tags = append(tags, "treasury:"+strings.ToUpper(tok.Symbol)+":"+strconv.Itoa(tok.Decimals))
					}
					if tEth, tErr := client.BalanceAt(rctx, tOwner, nil); tErr == nil && tEth != nil {
						treasury.BaseETHBalance = decimal.NewFromBigInt(tEth, -18).StringFixed(6)
					}
				}
				if common.IsHexAddress(hotAddr) && len(chain.Tokens) > 0 {
					queries = append(queries, hdwallet.ERC20BalanceQuery{
						Token: common.HexToAddress(chain.Tokens[0].Address),
						Owner: common.HexToAddress(hotAddr),
					})
					tags = append(tags, "hot:"+strings.ToUpper(chain.Tokens[0].Symbol)+":"+strconv.Itoa(chain.Tokens[0].Decimals))
				}
				if len(queries) > 0 {
					if bals, _, closeFn, qErr := readBalancesWithFallback(rctx, client, fallbacks, queries); qErr == nil && len(bals) == len(tags) {
						closeFn()
						for qi, tag := range tags {
							if bals[qi] == nil {
								continue
							}
							parts := strings.Split(tag, ":")
							dec, _ := strconv.Atoi(parts[2])
							val := AtomicToUSD(bals[qi], dec).StringFixed(2)
							if parts[0] == "treasury" && parts[1] == "USDC" {
								treasury.BaseUSDCBalance = val
							} else if parts[0] == "treasury" && parts[1] == "USDT" {
								treasury.BaseUSDTBalance = val
							} else if parts[0] == "hot" {
								hot.BaseUSDCBalance = val
							}
						}
					} else if closeFn != nil {
						closeFn()
					}
				}
			}
			chainStatuses[i] = row
		}(idx, ch)
	}
	wg.Wait()

	hot.Chains = chainStatuses
	for _, c := range chainStatuses {
		if c.IsPrimaryPool {
			hot.BaseETHBalance = c.NativeBalanceText
			hot.LowGasWarning = c.LowGasWarning
			break
		}
	}
	return treasury, hot
}

// 【功能】一键并发实扫全部已分配 HD 子钱包在 8 条 EVM 链上的真实稳定币余额并自动对账入库
func (e *Engine) ScanAllLiveChildWalletBalances(ctx context.Context) (int, string, []AdminLiveChildWalletHit, error) {
	orders, err := e.store.ListAllocatedHDOrders()
	if err != nil {
		return 0, "0.00", nil, err
	}
	if len(orders) == 0 {
		return 0, "0.00", []AdminLiveChildWalletHit{}, nil
	}

	cfg := e.store.GetRuntimeConfig()
	chains := ResolveActiveChains(cfg.EnabledChains)

	type hitPart struct {
		ord   CryptoOrder
		asset ChainAssetBalanceView
		usd   decimal.Decimal
	}
	var mu sync.Mutex
	var parts []hitPart
	var wg sync.WaitGroup

	for _, ch := range chains {
		wg.Add(1)
		go func(chain ChainSpec) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
			defer cancel()

			client, _, fallbacks, dErr := e.dialHealthyReadClient(cctx, chain)
			if dErr != nil {
				return
			}
			defer client.Close()

			type qMeta struct {
				ord CryptoOrder
				tok TokenSpec
			}
			var queries []hdwallet.ERC20BalanceQuery
			var metas []qMeta
			for _, ord := range orders {
				if !common.IsHexAddress(ord.DepositAddress) {
					continue
				}
				owner := common.HexToAddress(ord.DepositAddress)
				for _, tok := range chain.Tokens {
					queries = append(queries, hdwallet.ERC20BalanceQuery{
						Token: common.HexToAddress(tok.Address),
						Owner: owner,
					})
					metas = append(metas, qMeta{ord: ord, tok: tok})
				}
			}

			const chunkSize = 120
			minUSD := decimal.RequireFromString(MinValidDepositUSD)
			needsReconcile := make(map[string]CryptoOrder)

			for start := 0; start < len(queries); start += chunkSize {
				end := start + chunkSize
				if end > len(queries) {
					end = len(queries)
				}
				bals, activeClient, closeFn, bErr := readBalancesWithFallback(cctx, client, fallbacks, queries[start:end])
				if bErr != nil || len(bals) != end-start {
					if closeFn != nil {
						closeFn()
					}
					continue
				}
				for i, bal := range bals {
					if bal == nil || bal.Sign() <= 0 {
						continue
					}
					m := metas[start+i]
					usd := AtomicToUSD(bal, m.tok.Decimals)
					if usd.LessThan(minUSD) {
						continue
					}
					nativeText := "0.0000"
					if nBal, nErr := activeClient.BalanceAt(cctx, common.HexToAddress(m.ord.DepositAddress), nil); nErr == nil && nBal != nil && nBal.Sign() > 0 {
						nativeText = decimal.NewFromBigInt(nBal, -18).StringFixed(5)
					}
					mu.Lock()
					parts = append(parts, hitPart{
						ord: m.ord,
						asset: ChainAssetBalanceView{
							ChainID:       chain.ChainID,
							Network:       chain.ID,
							Name:          chain.Name,
							TokenSymbol:   m.tok.Symbol,
							TokenBalance:  formatCleanUSD(usd),
							NativeSymbol:  chain.NativeSymbol,
							NativeBalance: nativeText,
						},
						usd: usd,
					})
					mu.Unlock()

					accounted := e.store.SumUnsweptOrderDepositAtomic(m.ord.OrderID, chain.ChainID, m.tok.Address)
					if bal.Cmp(accounted) > 0 {
						needsReconcile[m.ord.MerchantOrderNo] = m.ord
					}
				}
				closeFn()
			}

			for _, ord := range needsReconcile {
				e.scanSingleOrderOnChain(cctx, ord, chain)
			}
		}(ch)
	}
	wg.Wait()

	byOrder := make(map[string]*AdminLiveChildWalletHit)
	sumByOrder := make(map[string]decimal.Decimal)
	totalLive := decimal.Zero

	for _, p := range parts {
		totalLive = totalLive.Add(p.usd)
		hit, ok := byOrder[p.ord.MerchantOrderNo]
		if !ok {
			hit = &AdminLiveChildWalletHit{
				MerchantOrderNo: p.ord.MerchantOrderNo,
				OrderStatus:     p.ord.Status,
				DerivationIndex: p.ord.DerivationIndex,
				DepositAddress:  p.ord.DepositAddress,
			}
			byOrder[p.ord.MerchantOrderNo] = hit
			sumByOrder[p.ord.MerchantOrderNo] = decimal.Zero
		}
		hit.Assets = append(hit.Assets, p.asset)
		sumByOrder[p.ord.MerchantOrderNo] = sumByOrder[p.ord.MerchantOrderNo].Add(p.usd)
	}

	var hits []AdminLiveChildWalletHit
	for k, hit := range byOrder {
		hit.TotalLiveUSD = sumByOrder[k].Round(2).StringFixed(2)
		hits = append(hits, *hit)
	}
	sort.Slice(hits, func(i, j int) bool {
		ai, _ := decimal.NewFromString(hits[i].TotalLiveUSD)
		aj, _ := decimal.NewFromString(hits[j].TotalLiveUSD)
		return ai.GreaterThan(aj)
	})

	return len(orders), totalLive.Round(2).StringFixed(2), hits, nil
}

// 【功能】按派生序号实时查询单个 HD 子钱包在全部启用 EVM 链上的稳定币与原生 Gas 余额
func (e *Engine) InspectSingleChildWalletLive(ctx context.Context, derivationIndex int) (CryptoOrder, []ChainAssetBalanceView, error) {
	ord, ok := e.store.GetOrderByDerivationIndex(derivationIndex)
	if !ok {
		return CryptoOrder{}, nil, os.ErrNotExist
	}
	if !common.IsHexAddress(ord.DepositAddress) {
		return ord, []ChainAssetBalanceView{}, nil
	}
	e.ScanOrderDeposits(ctx, ord.MerchantOrderNo, true)
	ord, _ = e.store.GetOrderByDerivationIndex(derivationIndex)

	cfg := e.store.GetRuntimeConfig()
	chains := ResolveActiveChains(cfg.EnabledChains)
	owner := common.HexToAddress(ord.DepositAddress)

	var mu sync.Mutex
	var assets []ChainAssetBalanceView
	var wg sync.WaitGroup

	for _, ch := range chains {
		wg.Add(1)
		go func(chain ChainSpec) {
			defer wg.Done()
			cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
			defer cancel()

			client, _, fallbacks, err := e.dialHealthyReadClient(cctx, chain)
			if err != nil {
				return
			}
			defer client.Close()

			nativeText := "0"
			hasNative := false
			if nBal, nErr := client.BalanceAt(cctx, owner, nil); nErr == nil && nBal != nil && nBal.Sign() > 0 {
				nativeText = decimal.NewFromBigInt(nBal, -18).StringFixed(6)
				hasNative = true
			}

			var queries []hdwallet.ERC20BalanceQuery
			for _, tok := range chain.Tokens {
				queries = append(queries, hdwallet.ERC20BalanceQuery{
					Token: common.HexToAddress(tok.Address),
					Owner: owner,
				})
			}
			bals, _, closeFn, bErr := readBalancesWithFallback(cctx, client, fallbacks, queries)
			if closeFn != nil {
				defer closeFn()
			}
			addedOnChain := false
			if bErr == nil && len(bals) == len(chain.Tokens) {
				for i, tok := range chain.Tokens {
					if bals[i] != nil && bals[i].Sign() > 0 {
						usd := AtomicToUSD(bals[i], tok.Decimals)
						if usd.GreaterThanOrEqual(decimal.RequireFromString("0.0001")) {
							mu.Lock()
							assets = append(assets, ChainAssetBalanceView{
								ChainID:       chain.ChainID,
								Network:       chain.ID,
								Name:          chain.Name,
								TokenSymbol:   tok.Symbol,
								TokenBalance:  formatCleanUSD(usd),
								NativeSymbol:  chain.NativeSymbol,
								NativeBalance: nativeText,
							})
							mu.Unlock()
							addedOnChain = true
						}
					}
				}
			}
			if !addedOnChain && hasNative {
				mu.Lock()
				assets = append(assets, ChainAssetBalanceView{
					ChainID:       chain.ChainID,
					Network:       chain.ID,
					Name:          chain.Name,
					TokenSymbol:   chain.Tokens[0].Symbol,
					TokenBalance:  "0.00",
					NativeSymbol:  chain.NativeSymbol,
					NativeBalance: nativeText,
				})
				mu.Unlock()
			}
		}(ch)
	}
	wg.Wait()

	sort.Slice(assets, func(i, j int) bool {
		return assets[i].ChainID < assets[j].ChainID
	})
	return ord, assets, nil
}

// 【功能】一键回收所有无待归集稳定币的闲置 HD 子钱包残留原生 Gas 回同地址热钱包
func (e *Engine) ReclaimAllIdleChildGas(ctx context.Context) ([]AdminGasReclaimItem, error) {
	if e.acctPriv == nil || e.hotGasPriv == nil {
		return nil, errors.New("keystore and hot gas wallet must be configured to reclaim gas")
	}
	hotAddr := common.HexToAddress(e.HotGasWalletAddress())
	if hotAddr == (common.Address{}) {
		return nil, errors.New("hot gas wallet address is empty")
	}

	_, children, _, err := e.store.BuildAdminWalletDBSnapshot(300, "", false)
	if err != nil {
		return nil, err
	}

	var idle []AdminChildWalletSummary
	for _, c := range children {
		uncol, _ := strconv.ParseFloat(c.UncollectedUSD, 64)
		risk, _ := strconv.ParseFloat(c.RiskHeldUSD, 64)
		if uncol < 0.01 && risk < 0.01 && c.DerivationIndex >= 0 && common.IsHexAddress(c.DepositAddress) {
			idle = append(idle, c)
		}
	}
	if len(idle) == 0 {
		return []AdminGasReclaimItem{}, nil
	}

	cfg := e.store.GetRuntimeConfig()
	chains := ResolveActiveChains(cfg.EnabledChains)

	var reclaimed []AdminGasReclaimItem
	for _, chain := range chains {
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		client, _, _, dErr := e.dialHealthyReadClient(cctx, chain)
		if dErr != nil {
			cancel()
			continue
		}
		for _, c := range idle {
			bal, bErr := client.BalanceAt(cctx, common.HexToAddress(c.DepositAddress), nil)
			if bErr != nil || bal == nil || bal.Sign() <= 0 {
				continue
			}
			childNode, kErr := e.acctPriv.DeriveChild(uint32(c.DerivationIndex))
			if kErr != nil {
				continue
			}
			childPriv, pErr := childNode.ECDSAPrivateKey()
			if pErr != nil {
				childNode.Zero()
				continue
			}
			txHash, amtWei, ok, rErr := gasbridge.ReclaimChildResidualNativeGas(cctx, client, chain.ChainID, childPriv, hotAddr)
			childNode.Zero()
			if rErr == nil && ok && amtWei != nil && amtWei.Sign() > 0 {
				reclaimed = append(reclaimed, AdminGasReclaimItem{
					ChainID:         chain.ChainID,
					Network:         chain.ID,
					NativeSymbol:    chain.NativeSymbol,
					DerivationIndex: c.DerivationIndex,
					ChildAddress:    c.DepositAddress,
					ReclaimedText:   decimal.NewFromBigInt(amtWei, -18).StringFixed(6),
					TxHash:          txHash.Hex(),
				})
			}
		}
		client.Close()
		cancel()
	}
	return reclaimed, nil
}

// 【功能】返回管理端钱包与归集全景数据（主金库、Base 主热钱包与 8 链 Gas、子钱包明细及入账归集流水）
func (s *Server) handleAdminWalletOverview(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	search := strings.TrimSpace(r.URL.Query().Get("search"))
	onlyNonZero := r.URL.Query().Get("only_non_zero") == "1" || strings.EqualFold(r.URL.Query().Get("only_non_zero"), "true")

	cfg := s.store.GetRuntimeConfig()
	mode := ResolveMode(cfg)
	stats, children, deposits, err := s.store.BuildAdminWalletDBSnapshot(limit, search, onlyNonZero)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	var treasury AdminTreasuryStatus
	var hot AdminHotWalletOverview
	if s.engine != nil {
		treasury, hot = s.engine.InspectAdminWalletsLive(r.Context(), cfg)
	} else {
		treasury = AdminTreasuryStatus{Address: cfg.TreasuryAddress}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"configured":      mode != ModeUnconfigured,
		"mode":            mode,
		"config":          cfg,
		"treasury":        treasury,
		"hot_wallet":      hot,
		"stats":           stats,
		"child_wallets":   children,
		"recent_deposits": deposits,
		"networks":        ResolveActiveChains(cfg.EnabledChains),
	})
}

// 【功能】触发管理端一键全量并发扫链核实所有 HD 子钱包真实稳定币余额
func (s *Server) handleAdminScanLiveBalances(w http.ResponseWriter, r *http.Request) {
	if s.engine == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "scanner engine is unavailable"})
		return
	}
	scanned, totalUSD, hits, err := s.engine.ScanAllLiveChildWalletBalances(r.Context())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                true,
		"scanned_addresses": scanned,
		"total_live_usd":    totalUSD,
		"non_zero_wallets":  hits,
	})
}

// 【功能】查询单个派生子钱包在 8 条 EVM 链上的实时稳定币与原生 Gas 余额
func (s *Server) handleAdminChildBalances(w http.ResponseWriter, r *http.Request) {
	if s.engine == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "scanner engine is unavailable"})
		return
	}
	idx, err := strconv.Atoi(strings.TrimSpace(r.PathValue("derivationIndex")))
	if err != nil || idx < 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid derivationIndex"})
		return
	}
	ord, assets, err := s.engine.InspectSingleChildWalletLive(r.Context(), idx)
	if errors.Is(err, os.ErrNotExist) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "child wallet not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"derivation_index": idx,
		"merchant_order_no": ord.MerchantOrderNo,
		"deposit_address":  ord.DepositAddress,
		"balances":         assets,
	})
}

// 【功能】一键回收闲置 HD 子钱包上的残余原生 Gas 至热钱包公池
func (s *Server) handleAdminReclaimGas(w http.ResponseWriter, r *http.Request) {
	if s.engine == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "scanner engine is unavailable"})
		return
	}
	items, err := s.engine.ReclaimAllIdleChildGas(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"reclaimed_count": len(items),
		"items":           items,
	})
}

// 【功能】手动重试单笔失败/待归集的入账归集（或通过 force=true 强制归集少付滞留资金）
func (s *Server) handleAdminRetryDepositSweep(w http.ResponseWriter, r *http.Request) {
	depID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("depositID")), 10, 64)
	if err != nil || depID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid depositID"})
		return
	}
	var body struct {
		Force bool `json:"force"`
	}
	if r.ContentLength > 0 {
		_ = readJSONBody(r, &body)
	}
	ord, err := s.store.AdminRetryDepositSweep(depID, body.Force)
	if errors.Is(err, os.ErrNotExist) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "deposit not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if s.engine != nil {
		go s.engine.TriggerAutoSweep(context.Background())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":    true,
		"order": ord,
	})
}

// 【功能】对风控拦截的入账记录执行人工放行或永久拦截并在放行达标时触发回调与归集
func (s *Server) handleAdminResolveDepositRisk(w http.ResponseWriter, r *http.Request) {
	depID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("depositID")), 10, 64)
	if err != nil || depID <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid depositID"})
		return
	}
	var body struct {
		Action string `json:"action"`
		Note   string `json:"note"`
	}
	if err := readJSONBody(r, &body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	ord, justPaid, err := s.store.AdminResolveDepositRisk(depID, body.Action, body.Note)
	if errors.Is(err, os.ErrNotExist) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "deposit not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if s.engine != nil && (justPaid || (ord.Status == "paid" && !ord.WebhookDelivered)) {
		go s.engine.deliverSingleWebhook(context.Background(), ord)
	}
	if s.engine != nil && ord.Status == "paid" {
		go s.engine.TriggerAutoSweep(context.Background())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"just_paid": justPaid,
		"order":     ord,
	})
}
