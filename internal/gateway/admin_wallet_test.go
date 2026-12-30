package gateway

import (
	"bytes"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/shopspring/decimal"
)

// 【功能】验证管理端钱包全景统计、风控放行/拦截与强制归集重试接口逻辑
func TestAdminWalletOverviewAndActions(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "admin_wallet.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore failed: %v", err)
	}
	defer store.Close()

	_, err = store.UpdateRuntimeConfig(RuntimeConfig{
		TreasuryAddress: "0x1111111111111111111111111111111111111111",
		AccountXPub:     "xpub6CUGRUonZSQ4TWtTMmzXdrXDtypWKiKrhko4egpiMZbpiaQL2jkwSB1icqYh2cfDfVxdx4df189oLKnC5fSwqPfgyP3hooxujYzAu3fDVmz",
		EnabledChains:   "base,arbitrum",
		CnyUsdRate:      7.20,
		OrderTTLSeconds: 1800,
	})
	if err != nil {
		t.Fatalf("UpdateRuntimeConfig failed: %v", err)
	}

	ord, err := store.CreateOrGetOrder(CreateOrderInput{
		MerchantOrderNo: "OP-TEST-WALLET-01",
		AmountUSD:       decimal.RequireFromString("10.00"),
	})
	if err != nil {
		t.Fatalf("CreateOrGetOrder failed: %v", err)
	}

	_, _, err = store.MatchAndRecordTransfer(TransferObservation{
		TargetMerchantNo:      ord.MerchantOrderNo,
		ChainID:               8453,
		Network:               "base",
		TokenSymbol:           "USDC",
		TokenAddress:          "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
		TokenDecimals:         6,
		TxHash:                "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		LogIndex:              0,
		BlockNumber:           100,
		Confirmations:         3,
		RequiredConfirmations: 2,
		FromAddress:           "0x2222222222222222222222222222222222222222",
		ToAddress:             ord.DepositAddress,
		AmountAtomic:          big.NewInt(12_000_000),
		AmountUSD:             decimal.RequireFromString("12.00"),
		RiskBlocked:           true,
		RiskReason:            "test risk hold",
	})
	if err != nil {
		t.Fatalf("MatchAndRecordTransfer failed: %v", err)
	}

	srv := NewServer(store, nil, "test-api-key")

	req := httptest.NewRequest(http.MethodGet, "/api/v1/admin/wallet/overview", nil)
	req.Header.Set("X-Api-Key", "test-api-key")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("overview HTTP %d: %s", rec.Code, rec.Body.String())
	}

	var overview struct {
		Stats          AdminWalletStats          `json:"stats"`
		ChildWallets   []AdminChildWalletSummary `json:"child_wallets"`
		RecentDeposits []AdminDepositLedgerRow   `json:"recent_deposits"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &overview); err != nil {
		t.Fatalf("json decode failed: %v", err)
	}
	if overview.Stats.TotalRiskHeldUSD != "12.00" || len(overview.RecentDeposits) != 1 {
		t.Fatalf("unexpected overview stats: %+v, deposits=%d", overview.Stats, len(overview.RecentDeposits))
	}

	depID := overview.RecentDeposits[0].ID
	allowBody := bytes.NewBufferString(`{"action":"allow","note":"verified clean"}`)
	allowReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/deposits/1/risk-action", allowBody)
	if depID != 1 {
		t.Fatalf("expected depID 1, got %d", depID)
	}
	allowReq.Header.Set("X-Api-Key", "test-api-key")
	allowRec := httptest.NewRecorder()
	srv.ServeHTTP(allowRec, allowReq)
	if allowRec.Code != http.StatusOK {
		t.Fatalf("risk-action allow HTTP %d: %s", allowRec.Code, allowRec.Body.String())
	}

	refreshed, ok := store.GetOrderByMerchantNo(ord.MerchantOrderNo)
	if !ok || refreshed.Status != "paid" || refreshed.OverpaidUSD != "2.00" {
		t.Fatalf("expected paid order with overpaid 2.00, got status=%s overpaid=%s", refreshed.Status, refreshed.OverpaidUSD)
	}

	retryReq := httptest.NewRequest(http.MethodPost, "/api/v1/admin/deposits/1/retry-sweep", bytes.NewBufferString(`{"force":false}`))
	retryReq.Header.Set("X-Api-Key", "test-api-key")
	retryRec := httptest.NewRecorder()
	srv.ServeHTTP(retryRec, retryReq)
	if retryRec.Code != http.StatusOK {
		t.Fatalf("retry-sweep HTTP %d: %s", retryRec.Code, retryRec.Body.String())
	}
}

// 【功能】验证单地址模式下显式指定订单号亦强制校验 4 位小数防撞金额且拒绝越界汇率
func TestSingleWalletRejectsMismatchedTargetTransferAndBadFxRate(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "single_wallet_guard.db")
	store, err := OpenStore(dbPath)
	if err != nil {
		t.Fatalf("OpenStore failed: %v", err)
	}
	defer store.Close()

	if _, err := store.UpdateRuntimeConfig(RuntimeConfig{
		TreasuryAddress: "0x3333333333333333333333333333333333333333",
		EnabledChains:   "base",
		CnyUsdRate:      50.0,
		OrderTTLSeconds: 1800,
	}); err == nil {
		t.Fatalf("expected out-of-range cny_usd_rate=50.0 to be rejected")
	}

	if _, err := store.UpdateRuntimeConfig(RuntimeConfig{
		TreasuryAddress: "0x3333333333333333333333333333333333333333",
		EnabledChains:   "base",
		CnyUsdRate:      7.20,
		OrderTTLSeconds: 1800,
	}); err != nil {
		t.Fatalf("valid UpdateRuntimeConfig failed: %v", err)
	}

	ord1, err := store.CreateOrGetOrder(CreateOrderInput{
		MerchantOrderNo: "OP-SINGLE-01",
		AmountUSD:       decimal.RequireFromString("15.94"),
	})
	if err != nil {
		t.Fatalf("CreateOrGetOrder ord1 failed: %v", err)
	}
	ord2, err := store.CreateOrGetOrder(CreateOrderInput{
		MerchantOrderNo: "OP-SINGLE-02",
		AmountUSD:       decimal.RequireFromString("15.94"),
	})
	if err != nil {
		t.Fatalf("CreateOrGetOrder ord2 failed: %v", err)
	}

	_, justPaid, err := store.MatchAndRecordTransfer(TransferObservation{
		TargetMerchantNo:      ord2.MerchantOrderNo,
		ChainID:               8453,
		Network:               "base",
		TokenSymbol:           "USDC",
		TokenAddress:          "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
		TokenDecimals:         6,
		TxHash:                "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		LogIndex:              0,
		BlockNumber:           200,
		Confirmations:         3,
		RequiredConfirmations: 2,
		FromAddress:           "0x4444444444444444444444444444444444444444",
		ToAddress:             ord2.DepositAddress,
		AmountAtomic:          big.NewInt(100_000_000),
		AmountUSD:             decimal.RequireFromString("100.00"),
		AutoSettleIfEnough:    true,
	})
	if err != nil {
		t.Fatalf("MatchAndRecordTransfer returned error: %v", err)
	}
	if justPaid {
		t.Fatalf("mismatched $100 transfer must NOT mark single-wallet order %s (pay=%s) as paid", ord2.MerchantOrderNo, ord2.PayAmountUSD)
	}
	chk2, _ := store.GetOrderByMerchantNo(ord2.MerchantOrderNo)
	if chk2.Status != "pending" || chk2.DepositCount != 0 {
		t.Fatalf("expected ord2 pending with 0 deposits, got status=%s deposits=%d", chk2.Status, chk2.DepositCount)
	}
	_ = ord1
}
