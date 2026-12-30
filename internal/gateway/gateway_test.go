package gateway

import (
	"encoding/hex"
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
		TxHash:                "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		LogIndex:              0,
		BlockNumber:           100,
		Confirmations:         6,
		RequiredConfirmations: 6,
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
		TxHash:                "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		LogIndex:              0,
		BlockNumber:           100,
		Confirmations:         10,
		RequiredConfirmations: 6,
		FromAddress:           "0x2222222222222222222222222222222222222222",
		ToAddress:             treasury,
		AmountUSD:             decimal.RequireFromString("15.5001"),
	})
	require.NoError(t, err)
	require.False(t, replayPaid)
}

// 【功能】验证 HD xpub 模式下每单派生独立专属地址与 HMAC Webhook 签名验签闭环
func TestHDXPubDedicatedAddressesAndWebhookSign(t *testing.T) {
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	require.NoError(t, err)
	_, xpub, err := hdwallet.EncryptSeedKeystore(seed, "unit-test-pass", hdwallet.DefaultAccountPath)
	require.NoError(t, err)

	dbPath := filepath.Join(t.TempDir(), "test_hd.db")
	st, err := OpenStore(dbPath)
	require.NoError(t, err)
	defer st.Close()

	_, err = st.UpdateRuntimeConfig(RuntimeConfig{
		AccountXPub:     xpub,
		TreasuryAddress: "0x3333333333333333333333333333333333333333",
		EnabledChains:   "bsc,base",
		CnyUsdRate:      7.20,
		OrderTTLSeconds: 1800,
	})
	require.NoError(t, err)

	a, err := st.CreateOrGetOrder(CreateOrderInput{
		MerchantOrderNo: "HD-1",
		AmountUSD:       decimal.RequireFromString("20.00"),
	})
	require.NoError(t, err)
	b, err := st.CreateOrGetOrder(CreateOrderInput{
		MerchantOrderNo: "HD-2",
		AmountUSD:       decimal.RequireFromString("20.00"),
	})
	require.NoError(t, err)

	require.NotEqual(t, a.DepositAddress, b.DepositAddress)
	require.Equal(t, "20.00", a.PayAmountUSD)
	require.Equal(t, "20.00", b.PayAmountUSD)

	body := []byte(`{"event":"order.paid","merchant_order_no":"HD-1"}`)
	sig := SignWebhookPayload("whsec_test_123", "1798600000", body)
	require.True(t, VerifyWebhookSignature("whsec_test_123", "1798600000", body, sig))
	require.False(t, VerifyWebhookSignature("whsec_wrong", "1798600000", body, sig))
}
