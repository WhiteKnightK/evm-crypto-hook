package gateway

import (
	"encoding/hex"
	"math/big"
	"path/filepath"
	"testing"

	"github.com/WhiteKnightK/evm-crypto-hook/internal/hdwallet"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"
)

// 【功能】验证单收款地址模式下并发同价订单的 4 位小数防撞尾数分配与防重放匹配
func TestSingleWalletUniqueAmountAndMatch(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "test_single.db")
	st, err := OpenStore(dbPath)
	require.NoError(t, err)
	defer st.Close()

	treasury := "0x1111111111111111111111111111111111111111"
	_, err = st.UpdateRuntimeConfig(RuntimeConfig{
		TreasuryAddress: treasury,
		EnabledChains:   "bsc,arbitrum,base,polygon",
		CnyUsdRate:      7.20,
		OrderTTLSeconds: 1800,
	})
	require.NoError(t, err)

	o1, err := st.CreateOrGetOrder(CreateOrderInput{
		MerchantOrderNo: "ORD-001",
		AmountUSD:       decimal.RequireFromString("15.50"),
	})
	require.NoError(t, err)
	require.Equal(t, "15.50", o1.PayAmountUSD)
	require.Equal(t, treasury, o1.DepositAddress)

	o2, err := st.CreateOrGetOrder(CreateOrderInput{
		MerchantOrderNo: "ORD-002",
		AmountUSD:       decimal.RequireFromString("15.50"),
	})
	require.NoError(t, err)
	require.Equal(t, "15.5001", o2.PayAmountUSD)

	matched, justPaid, err := st.MatchAndRecordTransfer(TransferObservation{
		ChainID:               56,
		Network:               "bsc",
		TokenSymbol:           "USDT",
		TokenAddress:          "0x55d398326f99059fF775485246999027B3197955",
		TokenDecimals:         18,
		TxHash:                "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		LogIndex:              0,
		BlockNumber:           100,
		Confirmations:         6,
		RequiredConfirmations: 3,
		FromAddress:           "0x2222222222222222222222222222222222222222",
		ToAddress:             treasury,
		AmountUSD:             decimal.RequireFromString("15.5001"),
	})
	require.NoError(t, err)
	require.True(t, justPaid)
	require.Equal(t, "ORD-002", matched.MerchantOrderNo)
	require.Equal(t, "paid", matched.Status)

	_, replayPaid, err := st.MatchAndRecordTransfer(TransferObservation{
		ChainID:               56,
		Network:               "bsc",
		TokenSymbol:           "USDT",
		TokenAddress:          "0x55d398326f99059fF775485246999027B3197955",
		TokenDecimals:         18,
		TxHash:                "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		LogIndex:              0,
		BlockNumber:           100,
		Confirmations:         10,
		RequiredConfirmations: 3,
		FromAddress:           "0x2222222222222222222222222222222222222222",
		ToAddress:             treasury,
		AmountUSD:             decimal.RequireFromString("15.5001"),
	})
	require.NoError(t, err)
	require.False(t, replayPaid)
}

// 【功能】验证 HD 专属地址模式下跨多链多笔任意金额合并累计、少付提示补差、多付提示退差与归集桶生成
func TestHDMultiChainAccumulationUnderpayAndOverpaySettlement(t *testing.T) {
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	require.NoError(t, err)
	_, xpub, err := hdwallet.EncryptSeedKeystore(seed, "unit-test-pass", hdwallet.DefaultAccountPath)
	require.NoError(t, err)

	dbPath := filepath.Join(t.TempDir(), "test_hd_multichain.db")
	st, err := OpenStore(dbPath)
	require.NoError(t, err)
	defer st.Close()

	_, err = st.UpdateRuntimeConfig(RuntimeConfig{
		AccountXPub:     xpub,
		TreasuryAddress: "0x3333333333333333333333333333333333333333",
		EnabledChains:   "all",
		CnyUsdRate:      7.15,
		OrderTTLSeconds: 1800,
	})
	require.NoError(t, err)

	ord, err := st.CreateOrGetOrder(CreateOrderInput{
		MerchantOrderNo: "OP-MULTI-001",
		AmountUSD:       decimal.RequireFromString("15.94"),
	})
	require.NoError(t, err)
	require.Equal(t, "15.94", ord.PayAmountUSD)
	require.Equal(t, "15.94", ord.BaseAmountUSD)

	ordAfter1, justPaid1, err := st.MatchAndRecordTransfer(TransferObservation{
		ChainID:               56,
		Network:               "bsc",
		TokenSymbol:           "USDT",
		TokenAddress:          "0x55d398326f99059fF775485246999027B3197955",
		TokenDecimals:         18,
		TxHash:                "0x1111111111111111111111111111111111111111111111111111111111111111",
		LogIndex:              0,
		BlockNumber:           1000,
		Confirmations:         3,
		RequiredConfirmations: 3,
		FromAddress:           "0x4444444444444444444444444444444444444444",
		ToAddress:             ord.DepositAddress,
		AmountUSD:             decimal.RequireFromString("6.00"),
	})
	require.NoError(t, err)
	require.False(t, justPaid1)
	require.Equal(t, "underpaid", ordAfter1.Status)
	require.Equal(t, "6.00", ordAfter1.ConfirmedTotalUSD)
	require.Equal(t, "9.94", ordAfter1.ShortfallUSD)
	require.Equal(t, "0.00", ordAfter1.OverpaidUSD)

	_, check1, err := st.ConfirmOrderSettlement("OP-MULTI-001")
	require.NoError(t, err)
	require.False(t, check1.Enough)
	require.Equal(t, "underpaid", check1.Outcome)
	require.Equal(t, "9.94", check1.ShortfallUSD)

	ordAfter2, justPaid2, err := st.MatchAndRecordTransfer(TransferObservation{
		ChainID:               42161,
		Network:               "arbitrum",
		TokenSymbol:           "USDC",
		TokenAddress:          "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
		TokenDecimals:         6,
		TxHash:                "0x2222222222222222222222222222222222222222222222222222222222222222",
		LogIndex:              1,
		BlockNumber:           2000,
		Confirmations:         1,
		RequiredConfirmations: 4,
		FromAddress:           "0x5555555555555555555555555555555555555555",
		ToAddress:             ord.DepositAddress,
		AmountUSD:             decimal.RequireFromString("5.00"),
	})
	require.NoError(t, err)
	require.False(t, justPaid2)
	require.Equal(t, "confirming", ordAfter2.Status)
	require.Equal(t, "11.00", ordAfter2.DetectedTotalUSD)
	require.Equal(t, "6.00", ordAfter2.ConfirmedTotalUSD)
	require.Equal(t, "5.00", ordAfter2.UnconfirmedTotalUSD)

	_, _, err = st.MatchAndRecordTransfer(TransferObservation{
		ChainID:               42161,
		Network:               "arbitrum",
		TokenSymbol:           "USDC",
		TokenAddress:          "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
		TokenDecimals:         6,
		TxHash:                "0x2222222222222222222222222222222222222222222222222222222222222222",
		LogIndex:              1,
		BlockNumber:           2000,
		Confirmations:         4,
		RequiredConfirmations: 4,
	})
	require.NoError(t, err)

	_, _, err = st.MatchAndRecordTransfer(TransferObservation{
		ChainID:               8453,
		Network:               "base",
		TokenSymbol:           "USDC",
		TokenAddress:          "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
		TokenDecimals:         6,
		TxHash:                "0x3333333333333333333333333333333333333333333333333333333333333333",
		LogIndex:              0,
		BlockNumber:           3000,
		Confirmations:         2,
		RequiredConfirmations: 2,
		FromAddress:           "0x6666666666666666666666666666666666666666",
		ToAddress:             ord.DepositAddress,
		AmountAtomic:          big.NewInt(9_000_000),
		AmountUSD:             decimal.RequireFromString("9.00"),
	})
	require.NoError(t, err)

	settledOrd, check3, err := st.ConfirmOrderSettlement("OP-MULTI-001")
	require.NoError(t, err)
	require.True(t, check3.Enough)
	require.True(t, check3.JustPaid)
	require.Equal(t, "paid_overpaid", check3.Outcome)
	require.Equal(t, "paid", settledOrd.Status)
	require.Equal(t, "20.00", settledOrd.PaidAmountUSD)
	require.Equal(t, "4.06", settledOrd.OverpaidUSD)
	require.Equal(t, "0.00", settledOrd.ShortfallUSD)
	require.Equal(t, 3, settledOrd.DepositCount)

	buckets, err := st.ListSweepableBuckets()
	require.NoError(t, err)
	require.Len(t, buckets, 3)

	body := []byte(`{"event":"order.paid","merchant_order_no":"OP-MULTI-001","overpaid_usd":"4.06"}`)
	sig := SignWebhookPayload("whsec_test_123", "1798600000", body)
	require.True(t, VerifyWebhookSignature("whsec_test_123", "1798600000", body, sig))
}
