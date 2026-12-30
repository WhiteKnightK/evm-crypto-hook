package zerox

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestQuoteValidatesBoundCrossChainRoute(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		require.Equal(t, "test-key", request.Header.Get("0x-api-key"))
		require.Equal(t, "42161", request.URL.Query().Get("originChain"))
		require.Equal(t, "8453", request.URL.Query().Get("destinationChain"))
		require.Equal(t, "20", request.URL.Query().Get("slippageBps"))
		_ = json.NewEncoder(w).Encode(map[string]any{
			"liquidityAvailable": true, "originChainId": 42161, "destinationChainId": 8453,
			"sellToken": "0x1111111111111111111111111111111111111111",
			"buyToken":  "0x2222222222222222222222222222222222222222",
			"issues":    map[string]any{"simulationIncomplete": false},
			"quotes": []any{map[string]any{
				"quoteId": "quote-1", "sellAmount": "100000000", "buyAmount": "99800000", "minBuyAmount": "99500000",
				"estimatedTimeSeconds": 30, "steps": []any{map[string]any{"provider": "Across"}},
				"issues": map[string]any{"simulationIncomplete": false, "allowance": map[string]any{"spender": "0x3333333333333333333333333333333333333333"}},
				"transaction": map[string]any{"chainType": "evm", "details": map[string]any{
					"to": "0x4444444444444444444444444444444444444444", "data": "0x12345678", "value": "0", "gas": "200000", "gasPrice": "1000000",
				}},
			}},
		})
	}))
	defer server.Close()
	client := NewClient(Config{APIKey: "test-key", BaseURL: server.URL, RequestTimeout: time.Second})
	quote, err := client.Quote(t.Context(), QuoteRequest{
		OriginChain: 42161, DestinationChain: 8453,
		SellToken: "0x1111111111111111111111111111111111111111", BuyToken: "0x2222222222222222222222222222222222222222",
		SellAmount: "100000000", OriginAddress: "0x5555555555555555555555555555555555555555", DestinationAddress: "0x6666666666666666666666666666666666666666",
	})
	require.NoError(t, err)
	require.Equal(t, "quote-1", quote.QuoteID)
	require.Equal(t, "99500000", quote.MinBuyAmount)
	require.Equal(t, "Across", quote.Bridge)
}

func TestStatusFindsBaseDestinationTransaction(t *testing.T) {
	destinationHash := "0x" + strings.Repeat("b", 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "bridge_filled", "bridge": "Across", "zid": "zid-1",
			"steps": []any{map[string]any{
				"type": "bridge", "originChainId": 42161, "destinationChainId": 8453,
				"settledBuyAmount": "99800000",
				"transactions":     []any{map[string]any{"chainId": 8453, "txHash": destinationHash}},
			}},
		})
	}))
	defer server.Close()
	status, err := NewClient(Config{APIKey: "test-key", BaseURL: server.URL, RequestTimeout: time.Second}).Status(
		t.Context(), 42161, "0x"+strings.Repeat("a", 64), "quote-1")
	require.NoError(t, err)
	hash, amount, ok := status.DestinationTransaction(8453)
	require.True(t, ok)
	require.Equal(t, destinationHash, hash)
	require.Equal(t, "99800000", amount)
}
