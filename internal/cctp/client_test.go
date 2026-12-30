package cctp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/stretchr/testify/require"
)

func TestQuoteRequestsFastForwardingWithNativeFee(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		require.Equal(t, "/v2/quote/burn/usdc/3/6", request.URL.Path)
		var body struct {
			Amount   string `json:"amount"`
			FeeToken string `json:"feeToken"`
			Requests []struct {
				Type string `json:"type"`
			} `json:"requests"`
		}
		require.NoError(t, json.NewDecoder(request.Body).Decode(&body))
		require.Equal(t, "100000000", body.Amount)
		require.Empty(t, body.FeeToken)
		require.Len(t, body.Requests, 2)
		require.Equal(t, "FORWARD", body.Requests[0].Type)
		require.Equal(t, "PRE_FINALITY", body.Requests[1].Type)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"signedQuote": "0x01020304", "issuedAt": time.Now().Unix(),
			"feeTotalAmount": "12345", "feeToken": common.Address{}.Hex(),
			"items": []any{
				map[string]any{"type": "FORWARD", "amount": "12000"},
				map[string]any{"type": "PRE_FINALITY", "amount": "345"},
			},
		})
	}))
	defer server.Close()

	quote, err := NewClient(Config{BaseURL: server.URL, RequestTimeout: time.Second}).Quote(t.Context(), 3, 6, "100000000")
	require.NoError(t, err)
	require.Equal(t, "12345", quote.FeeTotalAmount)
	require.Equal(t, "0x01020304", quote.SignedQuote)
	require.Len(t, quote.ID, 66)
}

func TestQuoteRejectsStandardForwardingResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"signedQuote": "0x01020304", "issuedAt": time.Now().Unix(),
			"feeTotalAmount": "12345", "feeToken": common.Address{}.Hex(),
			"items": []any{map[string]any{"type": "FORWARD", "amount": "12345"}},
		})
	}))
	defer server.Close()

	_, err := NewClient(Config{BaseURL: server.URL, RequestTimeout: time.Second}).Quote(t.Context(), 3, 6, "100000000")
	require.ErrorContains(t, err, "invalid upfront fee quote")
}

func TestQuoteUsesStandardForwardingWhenPreFinalityIsUnavailable(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		var body struct {
			Requests []struct {
				Type string `json:"type"`
			} `json:"requests"`
		}
		require.NoError(t, json.NewDecoder(request.Body).Decode(&body))
		require.Len(t, body.Requests, 1)
		require.Equal(t, "FORWARD", body.Requests[0].Type)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"signedQuote": "0x01020304", "issuedAt": time.Now().Unix(),
			"feeTotalAmount": "12345", "feeToken": common.Address{}.Hex(),
			"items": []any{map[string]any{"type": "FORWARD", "amount": "12345"}},
		})
	}))
	defer server.Close()

	quote, err := NewClient(Config{BaseURL: server.URL, RequestTimeout: time.Second}).Quote(t.Context(), 1, 6, "100000000")
	require.NoError(t, err)
	require.Equal(t, "12345", quote.FeeTotalAmount)
}

func TestBuildDepositTransactionBindsExactAmountRecipientAndRefund(t *testing.T) {
	treasury := "0x3333333333333333333333333333333333333333"
	token := "0xaf88d065e77c8cC2239327C5EDb3A432268e5831"
	payer := "0x2222222222222222222222222222222222222222"
	to, data, value, err := BuildDepositTransaction("100000000", BaseDomain, treasury, token, payer,
		Quote{SignedQuote: "0x01020304", FeeTotalAmount: "12345"})
	require.NoError(t, err)
	require.Equal(t, common.HexToAddress(MainnetTokenMessengerWithFees).Hex(), to)
	require.Equal(t, "12345", value)

	parsed, err := abi.JSON(strings.NewReader(tokenMessengerWithFeesABI))
	require.NoError(t, err)
	method := parsed.Methods["depositForBurnWithFees"]
	require.Equal(t, method.ID, common.FromHex(data)[:4])
	values, err := method.Inputs.Unpack(common.FromHex(data)[4:])
	require.NoError(t, err)
	require.Equal(t, "100000000", values[0].(interface{ String() string }).String())
	require.Equal(t, uint32(6), values[1])
	require.Equal(t, common.HexToAddress(token), values[3])
}

func TestMessageTreats404AsPendingAndParsesForwardedMint(t *testing.T) {
	txHash := "0x" + strings.Repeat("a", 64)
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		calls++
		if calls == 1 {
			http.NotFound(w, request)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"messages": []any{map[string]any{
			"status": "complete", "forwardState": "SUCCESS", "forwardTxHash": "0x" + strings.Repeat("b", 64),
			"decodedMessage": map[string]any{
				"sourceDomain": "3", "destinationDomain": "6",
				"decodedMessageBody": map[string]any{
					"burnToken":     "0xaf88d065e77c8cC2239327C5EDb3A432268e5831",
					"mintRecipient": "0x3333333333333333333333333333333333333333",
					"amount":        "100000000", "messageSender": MainnetTokenMessengerWithFees,
				},
			},
		}}})
	}))
	defer server.Close()
	client := NewClient(Config{BaseURL: server.URL, RequestTimeout: time.Second})

	_, found, err := client.Message(t.Context(), 3, txHash)
	require.NoError(t, err)
	require.False(t, found)
	message, found, err := client.Message(t.Context(), 3, txHash)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, uint32(3), message.SourceDomain)
	require.Equal(t, uint32(6), message.Destination)
	require.Equal(t, "100000000", message.Amount)
}
