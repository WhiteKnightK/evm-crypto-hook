package zerox

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

type Client struct {
	config Config
	http   *http.Client
}

const platformSlippageBPS = "20"

type QuoteRequest struct {
	OriginChain        int64
	DestinationChain   int64
	SellToken          string
	BuyToken           string
	SellAmount         string
	OriginAddress      string
	DestinationAddress string
}

type Transaction struct {
	To       string `json:"to"`
	Data     string `json:"data"`
	Value    string `json:"value"`
	Gas      string `json:"gas,omitempty"`
	GasPrice string `json:"gas_price,omitempty"`
}

type Quote struct {
	QuoteID          string
	SellAmount       string
	BuyAmount        string
	MinBuyAmount     string
	AllowanceSpender string
	Transaction      Transaction
	EstimatedSeconds int64
	Bridge           string
}

type StatusTransaction struct {
	ChainID int64  `json:"chainId"`
	TxHash  string `json:"txHash"`
}

type StatusStep struct {
	Type               string              `json:"type"`
	OriginChainID      int64               `json:"originChainId"`
	DestinationChainID int64               `json:"destinationChainId"`
	SellToken          string              `json:"sellToken"`
	BuyToken           string              `json:"buyToken"`
	SellAmount         string              `json:"sellAmount"`
	MinBuyAmount       string              `json:"minBuyAmount"`
	QuotedBuyAmount    string              `json:"quotedBuyAmount"`
	SettledBuyAmount   string              `json:"settledBuyAmount"`
	Transactions       []StatusTransaction `json:"transactions"`
}

type Status struct {
	State        string              `json:"status"`
	Bridge       string              `json:"bridge"`
	ZID          string              `json:"zid"`
	Steps        []StatusStep        `json:"steps"`
	Transactions []StatusTransaction `json:"transactions"`
	Failure      json.RawMessage     `json:"failure"`
}

func NewClient(config Config) *Client {
	timeout := config.RequestTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &Client{config: config, http: &http.Client{Timeout: timeout}}
}

func NewClientWithHTTP(config Config, client *http.Client) *Client {
	if client == nil {
		return NewClient(config)
	}
	return &Client{config: config, http: client}
}

func (client *Client) Quote(ctx context.Context, input QuoteRequest) (Quote, error) {
	query := url.Values{
		"originChain":        {strconv.FormatInt(input.OriginChain, 10)},
		"destinationChain":   {strconv.FormatInt(input.DestinationChain, 10)},
		"sellToken":          {input.SellToken},
		"buyToken":           {input.BuyToken},
		"sellAmount":         {input.SellAmount},
		"originAddress":      {input.OriginAddress},
		"destinationAddress": {input.DestinationAddress},
		"slippageBps":        {platformSlippageBPS},
		"sortQuotesBy":       {"price"},
		"maxNumQuotes":       {"1"},
	}
	var response struct {
		LiquidityAvailable bool   `json:"liquidityAvailable"`
		OriginChainID      int64  `json:"originChainId"`
		DestinationChainID int64  `json:"destinationChainId"`
		SellToken          string `json:"sellToken"`
		BuyToken           string `json:"buyToken"`
		Issues             struct {
			SimulationIncomplete bool `json:"simulationIncomplete"`
		} `json:"issues"`
		Quotes []struct {
			QuoteID          string `json:"quoteId"`
			SellAmount       string `json:"sellAmount"`
			BuyAmount        string `json:"buyAmount"`
			MinBuyAmount     string `json:"minBuyAmount"`
			EstimatedSeconds int64  `json:"estimatedTimeSeconds"`
			Steps            []struct {
				Provider string `json:"provider"`
			} `json:"steps"`
			Issues struct {
				SimulationIncomplete bool `json:"simulationIncomplete"`
				Allowance            *struct {
					Spender string `json:"spender"`
				} `json:"allowance"`
			} `json:"issues"`
			Transaction struct {
				ChainType string `json:"chainType"`
				Details   struct {
					To       string `json:"to"`
					Data     string `json:"data"`
					Value    string `json:"value"`
					Gas      string `json:"gas"`
					GasPrice string `json:"gasPrice"`
				} `json:"details"`
			} `json:"transaction"`
		} `json:"quotes"`
	}
	if err := client.get(ctx, "/cross-chain/quotes?"+query.Encode(), &response); err != nil {
		return Quote{}, err
	}
	if !response.LiquidityAvailable || len(response.Quotes) == 0 {
		return Quote{}, fmt.Errorf("0x has no executable route")
	}
	selected := response.Quotes[0]
	if response.OriginChainID != input.OriginChain || response.DestinationChainID != input.DestinationChain ||
		!sameAddress(response.SellToken, input.SellToken) || !sameAddress(response.BuyToken, input.BuyToken) ||
		selected.SellAmount != input.SellAmount || response.Issues.SimulationIncomplete || selected.Issues.SimulationIncomplete ||
		selected.Transaction.ChainType != "evm" || selected.QuoteID == "" || len(selected.QuoteID) > 160 ||
		!common.IsHexAddress(selected.Transaction.Details.To) || !validHexData(selected.Transaction.Details.Data) || len(selected.Transaction.Details.Data) > 512<<10 ||
		len(selected.BuyAmount) > 78 || len(selected.MinBuyAmount) > 78 || len(selected.Transaction.Details.Value) > 78 ||
		!positiveDecimal(selected.BuyAmount) || !positiveDecimal(selected.MinBuyAmount) || !nonNegativeDecimal(selected.Transaction.Details.Value) ||
		(selected.Transaction.Details.Gas != "" && !positiveDecimal(selected.Transaction.Details.Gas)) ||
		(selected.Transaction.Details.GasPrice != "" && !nonNegativeDecimal(selected.Transaction.Details.GasPrice)) {
		return Quote{}, fmt.Errorf("0x returned an invalid quote")
	}
	spender := ""
	if selected.Issues.Allowance != nil {
		if !common.IsHexAddress(selected.Issues.Allowance.Spender) {
			return Quote{}, fmt.Errorf("0x returned an invalid allowance spender")
		}
		spender = common.HexToAddress(selected.Issues.Allowance.Spender).Hex()
	}
	bridge := ""
	if len(selected.Steps) > 0 {
		bridge = selected.Steps[len(selected.Steps)-1].Provider
		if len(bridge) > 64 {
			return Quote{}, fmt.Errorf("0x returned an invalid bridge provider")
		}
	}
	return Quote{
		QuoteID: selected.QuoteID, SellAmount: selected.SellAmount, BuyAmount: selected.BuyAmount,
		MinBuyAmount: selected.MinBuyAmount, AllowanceSpender: spender, EstimatedSeconds: selected.EstimatedSeconds,
		Bridge: bridge, Transaction: Transaction{
			To: common.HexToAddress(selected.Transaction.Details.To).Hex(), Data: strings.ToLower(selected.Transaction.Details.Data),
			Value: selected.Transaction.Details.Value, Gas: selected.Transaction.Details.Gas, GasPrice: selected.Transaction.Details.GasPrice,
		},
	}, nil
}

func (client *Client) Status(ctx context.Context, originChain int64, originTxHash, quoteID string) (Status, error) {
	query := url.Values{
		"originChain":  {strconv.FormatInt(originChain, 10)},
		"originTxHash": {originTxHash},
		"quoteId":      {quoteID},
	}
	var status Status
	if err := client.get(ctx, "/cross-chain/status?"+query.Encode(), &status); err != nil {
		return Status{}, err
	}
	if strings.TrimSpace(status.State) == "" {
		return Status{}, fmt.Errorf("0x status is missing state")
	}
	return status, nil
}

func (status Status) DestinationTransaction(chainID int64) (string, string, bool) {
	settled := ""
	for _, step := range status.Steps {
		if step.DestinationChainID != chainID {
			continue
		}
		if step.SettledBuyAmount != "" {
			settled = step.SettledBuyAmount
		}
		for index := len(step.Transactions) - 1; index >= 0; index-- {
			if step.Transactions[index].ChainID == chainID && validHash(step.Transactions[index].TxHash) {
				return strings.ToLower(step.Transactions[index].TxHash), settled, true
			}
		}
	}
	for index := len(status.Transactions) - 1; index >= 0; index-- {
		if status.Transactions[index].ChainID == chainID && validHash(status.Transactions[index].TxHash) {
			return strings.ToLower(status.Transactions[index].TxHash), settled, true
		}
	}
	return "", settled, false
}

func (client *Client) get(ctx context.Context, path string, destination any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, client.config.BaseURL+path, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("0x-api-key", client.config.APIKey)
	request.Header.Set("0x-version", "v2")
	response, err := client.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	limited := io.LimitReader(response.Body, 2<<20)
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(limited, 8<<10))
		return fmt.Errorf("0x returned HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(body)))
	}
	if err := json.NewDecoder(limited).Decode(destination); err != nil {
		return fmt.Errorf("decode 0x response: %w", err)
	}
	return nil
}

func sameAddress(left, right string) bool {
	return common.IsHexAddress(left) && common.IsHexAddress(right) && common.HexToAddress(left) == common.HexToAddress(right)
}

func validHexData(value string) bool {
	if len(value) < 10 || !strings.HasPrefix(value, "0x") || len(value)%2 != 0 {
		return false
	}
	for _, char := range value[2:] {
		if !strings.ContainsRune("0123456789abcdefABCDEF", char) {
			return false
		}
	}
	return true
}

func positiveDecimal(value string) bool {
	integer, ok := new(big.Int).SetString(value, 10)
	return ok && integer.Sign() > 0
}

func nonNegativeDecimal(value string) bool {
	integer, ok := new(big.Int).SetString(value, 10)
	return ok && integer.Sign() >= 0
}

func validHash(value string) bool {
	if len(value) != 66 || !strings.HasPrefix(value, "0x") {
		return false
	}
	_, ok := new(big.Int).SetString(value[2:], 16)
	return ok
}
