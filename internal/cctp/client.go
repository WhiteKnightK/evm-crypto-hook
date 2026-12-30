package cctp

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

const tokenMessengerWithFeesABI = `[{"type":"function","name":"depositForBurnWithFees","stateMutability":"payable","inputs":[{"name":"amount","type":"uint256"},{"name":"destinationDomain","type":"uint32"},{"name":"mintRecipient","type":"bytes32"},{"name":"burnToken","type":"address"},{"name":"destinationCaller","type":"bytes32"},{"name":"claim","type":"tuple","components":[{"name":"signedQuote","type":"bytes"},{"name":"refundAddress","type":"address"}]}],"outputs":[]}]`

type Client struct {
	config Config
	http   *http.Client
}

type Quote struct {
	ID             string
	SignedQuote    string
	FeeTotalAmount string
	IssuedAt       int64
}

type Message struct {
	Status        string
	ForwardState  string
	ForwardTxHash string
	SourceDomain  uint32
	Destination   uint32
	BurnToken     string
	MintRecipient string
	Amount        string
	MessageSender string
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

func (client *Client) Quote(ctx context.Context, sourceDomain, destinationDomain uint32, amount string) (Quote, error) {
	if !positiveDecimal(amount) || sourceDomain == destinationDomain {
		return Quote{}, fmt.Errorf("invalid CCTP quote request")
	}
	requests := []map[string]string{{"type": "FORWARD"}}
	preFinality := supportsPreFinality(sourceDomain)
	if preFinality {
		requests = append(requests, map[string]string{"type": "PRE_FINALITY"})
	}
	body, err := json.Marshal(map[string]any{"amount": amount, "requests": requests})
	if err != nil {
		return Quote{}, err
	}
	path := fmt.Sprintf("/v2/quote/burn/usdc/%d/%d", sourceDomain, destinationDomain)
	var response struct {
		SignedQuote    string `json:"signedQuote"`
		FeeTotalAmount string `json:"feeTotalAmount"`
		FeeToken       string `json:"feeToken"`
		IssuedAt       int64  `json:"issuedAt"`
		Items          []struct {
			Type   string `json:"type"`
			Amount string `json:"amount"`
		} `json:"items"`
	}
	if err := client.do(ctx, http.MethodPost, path, bytes.NewReader(body), &response); err != nil {
		return Quote{}, err
	}
	quoteBytes, err := decodeHex(response.SignedQuote)
	issuedAt := time.Unix(response.IssuedAt, 0)
	if err != nil || len(quoteBytes) == 0 || len(quoteBytes) > 64<<10 || len(response.FeeTotalAmount) > 78 ||
		!nonNegativeDecimal(response.FeeTotalAmount) || issuedAt.Before(time.Now().Add(-15*time.Minute)) || issuedAt.After(time.Now().Add(15*time.Minute)) ||
		(response.FeeToken != "" && (!common.IsHexAddress(response.FeeToken) || common.HexToAddress(response.FeeToken) != (common.Address{}))) ||
		!validQuoteItems(response.FeeTotalAmount, response.Items, preFinality) {
		return Quote{}, fmt.Errorf("Circle returned an invalid upfront fee quote")
	}
	return Quote{
		ID: crypto.Keccak256Hash(quoteBytes).Hex(), SignedQuote: strings.ToLower(response.SignedQuote),
		FeeTotalAmount: response.FeeTotalAmount, IssuedAt: response.IssuedAt,
	}, nil
}

func supportsPreFinality(sourceDomain uint32) bool {
	switch sourceDomain {
	case 0, 2, 3, 6, 11:
		return true
	default:
		return false
	}
}

func validQuoteItems(total string, items []struct {
	Type   string `json:"type"`
	Amount string `json:"amount"`
}, preFinality bool) bool {
	expected := []string{"FORWARD"}
	if preFinality {
		expected = append(expected, "PRE_FINALITY")
	}
	if len(items) != len(expected) {
		return false
	}
	calculated := new(big.Int)
	for index, item := range items {
		if item.Type != expected[index] {
			return false
		}
		amount, ok := new(big.Int).SetString(item.Amount, 10)
		if !ok || amount.Sign() < 0 || len(item.Amount) > 78 {
			return false
		}
		calculated.Add(calculated, amount)
	}
	return calculated.String() == total
}

func BuildDepositTransaction(amount string, destinationDomain uint32, destinationTreasury, burnToken, refundAddress string, quote Quote) (string, string, string, error) {
	transferAmount, ok := new(big.Int).SetString(amount, 10)
	feeAmount, feeOK := new(big.Int).SetString(quote.FeeTotalAmount, 10)
	signedQuote, quoteErr := decodeHex(quote.SignedQuote)
	if !ok || transferAmount.Sign() <= 0 || !feeOK || feeAmount.Sign() < 0 || quoteErr != nil || len(signedQuote) == 0 ||
		!common.IsHexAddress(destinationTreasury) || !common.IsHexAddress(burnToken) || !common.IsHexAddress(refundAddress) {
		return "", "", "", fmt.Errorf("invalid CCTP deposit parameters")
	}
	parsed, err := abi.JSON(strings.NewReader(tokenMessengerWithFeesABI))
	if err != nil {
		return "", "", "", err
	}
	var recipient [32]byte
	copy(recipient[12:], common.HexToAddress(destinationTreasury).Bytes())
	type quoteClaim struct {
		SignedQuote   []byte
		RefundAddress common.Address
	}
	data, err := parsed.Pack("depositForBurnWithFees", transferAmount, destinationDomain, recipient,
		common.HexToAddress(burnToken), [32]byte{}, quoteClaim{SignedQuote: signedQuote, RefundAddress: common.HexToAddress(refundAddress)})
	if err != nil {
		return "", "", "", fmt.Errorf("encode CCTP deposit: %w", err)
	}
	return common.HexToAddress(MainnetTokenMessengerWithFees).Hex(), "0x" + hex.EncodeToString(data), feeAmount.String(), nil
}

func (client *Client) Message(ctx context.Context, sourceDomain uint32, txHash string) (Message, bool, error) {
	if !validHash(txHash) {
		return Message{}, false, fmt.Errorf("invalid CCTP source transaction hash")
	}
	path := fmt.Sprintf("/v2/messages/%d?transactionHash=%s", sourceDomain, url.QueryEscape(txHash))
	var response struct {
		Messages []struct {
			Status        string `json:"status"`
			ForwardState  string `json:"forwardState"`
			ForwardTxHash string `json:"forwardTxHash"`
			Decoded       struct {
				SourceDomain      json.RawMessage `json:"sourceDomain"`
				DestinationDomain json.RawMessage `json:"destinationDomain"`
				Body              struct {
					BurnToken     string `json:"burnToken"`
					MintRecipient string `json:"mintRecipient"`
					Amount        string `json:"amount"`
					MessageSender string `json:"messageSender"`
				} `json:"decodedMessageBody"`
			} `json:"decodedMessage"`
		} `json:"messages"`
	}
	err := client.do(ctx, http.MethodGet, path, nil, &response)
	if statusError, ok := err.(*HTTPError); ok && statusError.StatusCode == http.StatusNotFound {
		return Message{}, false, nil
	}
	if err != nil {
		return Message{}, false, err
	}
	if len(response.Messages) == 0 {
		return Message{}, false, nil
	}
	if len(response.Messages) != 1 {
		return Message{}, false, fmt.Errorf("Circle returned multiple CCTP messages for one recharge")
	}
	item := response.Messages[0]
	if !strings.EqualFold(item.Status, "complete") {
		return Message{Status: item.Status, ForwardState: item.ForwardState}, true, nil
	}
	source, sourceErr := parseJSONUint(item.Decoded.SourceDomain)
	destination, destinationErr := parseJSONUint(item.Decoded.DestinationDomain)
	if sourceErr != nil || destinationErr != nil {
		return Message{}, false, fmt.Errorf("Circle returned invalid CCTP domains")
	}
	if item.ForwardTxHash != "" && !validHash(item.ForwardTxHash) {
		return Message{}, false, fmt.Errorf("Circle returned an invalid forwarding transaction hash")
	}
	return Message{
		Status: item.Status, ForwardState: item.ForwardState, ForwardTxHash: strings.ToLower(item.ForwardTxHash),
		SourceDomain: uint32(source), Destination: uint32(destination), BurnToken: item.Decoded.Body.BurnToken,
		MintRecipient: item.Decoded.Body.MintRecipient, Amount: item.Decoded.Body.Amount,
		MessageSender: item.Decoded.Body.MessageSender,
	}, true, nil
}

type HTTPError struct {
	StatusCode int
	Body       string
}

func (err *HTTPError) Error() string {
	return fmt.Sprintf("Circle returned HTTP %d: %s", err.StatusCode, err.Body)
}

func (client *Client) do(ctx context.Context, method, path string, body io.Reader, destination any) error {
	request, err := http.NewRequestWithContext(ctx, method, client.config.BaseURL+path, body)
	if err != nil {
		return err
	}
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := client.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	limited := io.LimitReader(response.Body, 2<<20)
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		data, _ := io.ReadAll(io.LimitReader(limited, 8<<10))
		return &HTTPError{StatusCode: response.StatusCode, Body: strings.TrimSpace(string(data))}
	}
	decoder := json.NewDecoder(limited)
	decoder.UseNumber()
	if err := decoder.Decode(destination); err != nil {
		return fmt.Errorf("decode Circle response: %w", err)
	}
	return nil
}

func decodeHex(value string) ([]byte, error) {
	if !strings.HasPrefix(value, "0x") || len(value)%2 != 0 {
		return nil, fmt.Errorf("invalid hex")
	}
	return hex.DecodeString(value[2:])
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
	_, err := hex.DecodeString(value[2:])
	return err == nil
}

func parseJSONUint(value json.RawMessage) (uint64, error) {
	raw := strings.Trim(strings.TrimSpace(string(value)), `"`)
	return strconv.ParseUint(raw, 10, 32)
}
