package gasbridge

import (
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"
)

type fakeBaseRPC struct {
	hotBalance *big.Int
	sentTxs    []*types.Transaction
}

// 【功能】模拟查询账户原生 ETH 余额
func (f *fakeBaseRPC) BalanceAt(_ context.Context, _ common.Address, _ *big.Int) (*big.Int, error) {
	return new(big.Int).Set(f.hotBalance), nil
}

// 【功能】模拟查询待打包 Nonce
func (f *fakeBaseRPC) PendingNonceAt(_ context.Context, _ common.Address) (uint64, error) {
	return 7, nil
}

// 【功能】模拟返回建议 Gas 单价
func (f *fakeBaseRPC) SuggestGasPrice(_ context.Context) (*big.Int, error) {
	return big.NewInt(10_000_000), nil
}

// 【功能】模拟估算交易 Gas 用量
func (f *fakeBaseRPC) EstimateGas(_ context.Context, _ ethereum.CallMsg) (uint64, error) {
	return 45_000, nil
}

// 【功能】模拟广播签名交易
func (f *fakeBaseRPC) SendTransaction(_ context.Context, tx *types.Transaction) error {
	f.sentTxs = append(f.sentTxs, tx)
	return nil
}

// 【功能】模拟执行合约只读调用（含 OP Stack L1 费用预言机返回）
func (f *fakeBaseRPC) CallContract(_ context.Context, _ ethereum.CallMsg, _ *big.Int) ([]byte, error) {
	out := make([]byte, 32)
	big.NewInt(1_000_000_000).FillBytes(out)
	return out, nil
}

// 【功能】模拟查询目标地址合约字节码
func (f *fakeBaseRPC) CodeAt(_ context.Context, _ common.Address, _ *big.Int) ([]byte, error) {
	return []byte{0x60, 0x80, 0x60, 0x40}, nil
}

// 【功能】验证免密钥 Relay 跨链补 Gas 报价安全拦截、签名广播与元数据编解码闭环
func TestExecuteBaseCrossChainGasRefuelViaRelay(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		sellAmt := body["amount"].(string)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"requestId": "0xreq_test_123",
			"steps": []map[string]any{
				{
					"kind": "transaction",
					"items": []map[string]any{
						{
							"data": map[string]any{
								"to":      "0x4cd00e387622c35bddb9b4c962c136462338bc31",
								"data":    "0x49290c1c0000000000000000000000001111111111111111111111111111111111111111",
								"value":   sellAmt,
								"gas":     "42000",
								"chainId": 8453,
							},
						},
					},
				},
			},
			"details": map[string]any{
				"currencyOut": map[string]any{
					"minimumAmount": "450000000000000",
					"amount":        "460000000000000",
				},
			},
		})
	}))
	defer srv.Close()

	t.Setenv("RELAY_API_BASE_URL", srv.URL)
	t.Setenv("ZEROX_API_KEY", "")

	hotKey, err := crypto.GenerateKey()
	require.NoError(t, err)

	rpc := &fakeBaseRPC{hotBalance: big.NewInt(50_000_000_000_000_000)}
	childAddr := common.HexToAddress("0x81c1849c8d987E233D9d65d83DB425326D0eAdFD")
	deficit := big.NewInt(120_000_000_000_000)

	res, err := ExecuteBaseCrossChainGasRefuel(context.Background(), rpc, srv.Client(), hotKey, RefuelRequest{
		TargetChainID:    56,
		ChildAddress:     childAddr,
		ChildHasWei:      big.NewInt(10_000_000_000_000),
		DeficitWei:       deficit,
		DepositAmountUSD: decimal.RequireFromString("15.94"),
		GasTopupAttempts: 0,
	})
	require.NoError(t, err)
	require.Equal(t, "relay", res.Provider)
	require.Equal(t, "0xreq_test_123", res.RequestID)
	require.Equal(t, big.NewInt(130_000_000_000_000), res.TargetReadyWei)
	require.Len(t, rpc.sentTxs, 1)

	meta := FormatQuoteMeta(res.Provider, res.RequestID, res.TargetReadyWei)
	ok, prov, reqID, ready := ParseQuoteMeta(meta)
	require.True(t, ok)
	require.Equal(t, "relay", prov)
	require.Equal(t, "0xreq_test_123", reqID)
	require.Equal(t, big.NewInt(130_000_000_000_000), ready)

	require.True(t, HasForbiddenERC20Selector([]byte{0xa9, 0x05, 0x9c, 0xbb, 0x00}))
	require.False(t, HasForbiddenERC20Selector([]byte{0x49, 0x29, 0x0c, 0x1c, 0x00}))
}
