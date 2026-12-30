package gasbridge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WhiteKnightK/evm-crypto-hook/internal/hdwallet"
	"github.com/WhiteKnightK/evm-crypto-hook/internal/zerox"
	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/shopspring/decimal"
)

const (
	BaseChainID              = int64(8453)
	ZeroAddressHex           = "0x0000000000000000000000000000000000000000"
	ZeroXNativeTokenHex      = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE"
	CrossChainGasQuotePrefix = "gas:"

	minBaseGasRefuelWei = int64(80_000_000_000_000)
	maxBaseGasRefuelWei = int64(1_800_000_000_000_000)
)

type BaseRPC interface {
	hdwallet.SweepRPC
	CodeAt(ctx context.Context, contract common.Address, blockNumber *big.Int) ([]byte, error)
}

type RefuelRequest struct {
	TargetChainID    int64
	ChildAddress     common.Address
	ChildHasWei      *big.Int
	DeficitWei       *big.Int
	DepositAmountUSD decimal.Decimal
	GasTopupAttempts int
}

type RefuelResult struct {
	Provider       string
	BaseTxHash     common.Hash
	SpentBaseWei   *big.Int
	RequestID      string
	TargetReadyWei *big.Int
}

type crossChainGasQuote struct {
	Provider         string
	RequestID        string
	MinBuyAmountWei  *big.Int
	AllowanceSpender string
	To               string
	Data             string
	Value            string
	Gas              string
}

var (
	spotMu        sync.RWMutex
	spotPrices    map[string]float64
	spotUpdatedAt time.Time
)

// 【功能】编码跨链补 Gas 追踪元数据（格式 gas:<provider>:<requestId>|<targetReadyWei>）
func FormatQuoteMeta(provider, requestID string, targetReadyWei *big.Int) string {
	readyStr := "0"
	if targetReadyWei != nil && targetReadyWei.Sign() > 0 {
		readyStr = targetReadyWei.String()
	}
	return fmt.Sprintf("%s%s:%s|%s", CrossChainGasQuotePrefix, provider, strings.TrimSpace(requestID), readyStr)
}

// 【功能】解析跨链补 Gas 追踪元数据为供应商、请求单号与目标子钱包就绪阈值
func ParseQuoteMeta(raw string) (bool, string, string, *big.Int) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, CrossChainGasQuotePrefix) {
		return false, "", "", nil
	}
	rest := strings.TrimPrefix(trimmed, CrossChainGasQuotePrefix)
	var readyWei *big.Int
	if bar := strings.LastIndex(rest, "|"); bar >= 0 {
		if parsed, ok := new(big.Int).SetString(strings.TrimSpace(rest[bar+1:]), 10); ok && parsed.Sign() > 0 {
			readyWei = parsed
		}
		rest = strings.TrimSpace(rest[:bar])
	}
	provider := "relay"
	reqID := rest
	if colon := strings.Index(rest, ":"); colon > 0 {
		provider = strings.TrimSpace(rest[:colon])
		reqID = strings.TrimSpace(rest[colon+1:])
	}
	return true, provider, reqID, readyWei
}

// 【功能】返回目标 EVM 链对应的原生 Gas 代币符号
func NativeSymbolForChain(chainID int64) string {
	switch chainID {
	case 56:
		return "BNB"
	case 137:
		return "POL"
	case 43114:
		return "AVAX"
	default:
		return "ETH"
	}
}

// 【功能】实时拉取主流原生 Gas 代币美元现价并缓存 3 分钟供跨链换算使用
func FetchLiveNativeSpotPrices(ctx context.Context) map[string]float64 {
	spotMu.RLock()
	if len(spotPrices) > 0 && time.Since(spotUpdatedAt) < 3*time.Minute {
		copied := make(map[string]float64, len(spotPrices))
		for k, v := range spotPrices {
			copied[k] = v
		}
		spotMu.RUnlock()
		return copied
	}
	spotMu.RUnlock()

	prices := map[string]float64{
		"ETH":  1700.0,
		"BNB":  560.0,
		"POL":  0.10,
		"AVAX": 8.0,
	}
	client := &http.Client{Timeout: 3 * time.Second}
	pairs := []struct {
		sym  string
		pair string
	}{
		{"ETH", "ETHUSDT"},
		{"BNB", "BNBUSDT"},
		{"POL", "POLUSDT"},
		{"AVAX", "AVAXUSDT"},
	}
	fetchedAny := false
	for _, p := range pairs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.binance.com/api/v3/ticker/price?symbol="+p.pair, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		var out struct {
			Price string `json:"price"`
		}
		if resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&out) == nil {
			if val, pErr := decimal.NewFromString(out.Price); pErr == nil && val.IsPositive() {
				f, _ := val.Float64()
				if f > 0 {
					prices[p.sym] = f
					fetchedAny = true
				}
			}
		}
		resp.Body.Close()
	}
	if fetchedAny {
		spotMu.Lock()
		spotPrices = make(map[string]float64, len(prices))
		for k, v := range prices {
			spotPrices[k] = v
		}
		spotUpdatedAt = time.Now()
		spotMu.Unlock()
	}
	return prices
}

// 【功能】根据目标链原生 Gas 缺口与实时汇率估算需要从 Base 主池兑出的原生 ETH 数量（含安全上下限）
func EstimateBaseWeiForTargetGas(ctx context.Context, targetChainID int64, deficitWei *big.Int) *big.Int {
	floor := big.NewInt(minBaseGasRefuelWei)
	ceiling := big.NewInt(maxBaseGasRefuelWei)
	if deficitWei == nil || deficitWei.Sign() <= 0 {
		return floor
	}
	spot := FetchLiveNativeSpotPrices(ctx)
	ethUSD := spot["ETH"]
	if ethUSD <= 0 {
		ethUSD = 1700.0
	}
	targetUSD := spot[NativeSymbolForChain(targetChainID)]
	if targetUSD <= 0 {
		targetUSD = ethUSD
	}
	deficitNative := decimal.NewFromBigInt(deficitWei, -18)
	baseETHNeeded := deficitNative.
		Mul(decimal.NewFromFloat(targetUSD)).
		Div(decimal.NewFromFloat(ethUSD)).
		Mul(decimal.NewFromFloat(1.40)).
		Add(decimal.NewFromFloat(0.000035))
	estWei := baseETHNeeded.Mul(decimal.New(1, 18)).Ceil().BigInt()
	if estWei.Cmp(floor) < 0 {
		return floor
	}
	if estWei.Cmp(ceiling) > 0 {
		return ceiling
	}
	return estWei
}

// 【功能】校验跨链补 Gas 的 calldata 不含任何 ERC-20 转账或授权函数选择器（硬隔离热钱包代币安全）
func HasForbiddenERC20Selector(calldata []byte) bool {
	if len(calldata) < 4 {
		return true
	}
	sel := calldata[:4]
	forbidden := [][4]byte{
		{0xa9, 0x05, 0x9c, 0xbb},
		{0x09, 0x5e, 0xa7, 0xb3},
		{0x23, 0xb8, 0x72, 0xdd},
		{0x39, 0x50, 0x93, 0x51},
	}
	for _, f := range forbidden {
		if bytes.Equal(sel, f[:]) {
			return true
		}
	}
	return false
}

// 【功能】使用 Base 主热钱包的原生 ETH 自动跨链向任意非 Base 目标链子地址直补所需原生 Gas（优先 0x v2，免 Key 自动走 Relay 协议）
func ExecuteBaseCrossChainGasRefuel(
	ctx context.Context,
	baseRPC BaseRPC,
	httpClient *http.Client,
	hotGasKey *ecdsa.PrivateKey,
	req RefuelRequest,
) (RefuelResult, error) {
	if baseRPC == nil || hotGasKey == nil || req.TargetChainID <= 0 || req.TargetChainID == BaseChainID ||
		req.ChildAddress == (common.Address{}) || req.DeficitWei == nil || req.DeficitWei.Sign() <= 0 {
		return RefuelResult{}, hdwallet.ErrInvalidSweepRequest
	}
	if req.GasTopupAttempts >= hdwallet.DefaultMaxGasTopupAttempts {
		return RefuelResult{}, hdwallet.ErrGasTopupLimitExceeded
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 12 * time.Second}
	}

	hotAddr := crypto.PubkeyToAddress(hotGasKey.PublicKey)
	maxCap := big.NewInt(maxBaseGasRefuelWei)
	if req.DepositAmountUSD.IsPositive() {
		ethUSD := FetchLiveNativeSpotPrices(ctx)["ETH"]
		if ethUSD <= 0 {
			ethUSD = 1700.0
		}
		dynCap := req.DepositAmountUSD.Mul(decimal.NewFromFloat(0.25)).Div(decimal.NewFromFloat(ethUSD)).Mul(decimal.New(1, 18)).Ceil().BigInt()
		hardCeiling := big.NewInt(5_000_000_000_000_000)
		if dynCap.Cmp(hardCeiling) > 0 {
			dynCap = hardCeiling
		}
		if dynCap.Cmp(maxCap) > 0 {
			maxCap = dynCap
		}
	}

	sellWei := EstimateBaseWeiForTargetGas(ctx, req.TargetChainID, req.DeficitWei)
	if sellWei.Cmp(maxCap) > 0 {
		sellWei = new(big.Int).Set(maxCap)
	}

	var chosen crossChainGasQuote
	var chosenSellWei *big.Int
	for attempt := 0; attempt < 3; attempt++ {
		q, qErr := fetchCrossChainNativeGasQuote(ctx, httpClient, hotAddr, req.ChildAddress, req.TargetChainID, sellWei)
		if qErr != nil {
			if sellWei.Cmp(maxCap) >= 0 {
				return RefuelResult{}, fmt.Errorf("cross-chain gas quote failed: %w", qErr)
			}
			doubled := new(big.Int).Mul(sellWei, big.NewInt(2))
			if doubled.Cmp(maxCap) > 0 {
				doubled.Set(maxCap)
			}
			sellWei = doubled
			continue
		}
		if q.MinBuyAmountWei != nil && q.MinBuyAmountWei.Cmp(req.DeficitWei) >= 0 {
			chosen = q
			chosenSellWei = new(big.Int).Set(sellWei)
			break
		}
		if sellWei.Cmp(maxCap) >= 0 {
			return RefuelResult{}, fmt.Errorf("cross-chain gas quote minBuy=%v below deficit=%s at safety cap", q.MinBuyAmountWei, req.DeficitWei.String())
		}
		nextSell := new(big.Int).Mul(sellWei, big.NewInt(2))
		if q.MinBuyAmountWei != nil && q.MinBuyAmountWei.Sign() > 0 {
			scaled := new(big.Int).Mul(sellWei, req.DeficitWei)
			scaled.Div(scaled, q.MinBuyAmountWei)
			scaled.Mul(scaled, big.NewInt(130))
			scaled.Div(scaled, big.NewInt(100))
			if scaled.Cmp(nextSell) > 0 {
				nextSell = scaled
			}
		}
		if nextSell.Cmp(maxCap) > 0 {
			nextSell.Set(maxCap)
		}
		sellWei = nextSell
	}

	if chosenSellWei == nil || strings.TrimSpace(chosen.RequestID) == "" {
		return RefuelResult{}, errors.New("cross-chain gas quote unavailable within safety cap")
	}
	if strings.TrimSpace(chosen.AllowanceSpender) != "" {
		return RefuelResult{}, errors.New("native gas quote unexpectedly requested token allowance")
	}
	if !common.IsHexAddress(chosen.To) {
		return RefuelResult{}, errors.New("native gas quote returned invalid target contract")
	}
	targetContract := common.HexToAddress(chosen.To)
	if targetContract == (common.Address{}) || targetContract == hotAddr || targetContract == req.ChildAddress ||
		targetContract == common.HexToAddress("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913") ||
		targetContract == common.HexToAddress("0xd9aAEc86B65D86f6A7B5B1b0c42FFA531710b6CA") ||
		targetContract == common.HexToAddress("0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2") {
		return RefuelResult{}, errors.New("native gas quote target address blocked by safety policy")
	}
	txData := common.FromHex(chosen.Data)
	if len(txData) < 4 || HasForbiddenERC20Selector(txData) {
		return RefuelResult{}, errors.New("native gas quote calldata rejected by safety policy")
	}
	txValue, valOK := new(big.Int).SetString(strings.TrimSpace(chosen.Value), 10)
	maxAllowedVal := new(big.Int).Div(new(big.Int).Mul(chosenSellWei, big.NewInt(105)), big.NewInt(100))
	if !valOK || txValue.Sign() <= 0 || txValue.Cmp(maxAllowedVal) > 0 || txValue.Cmp(maxCap) > 0 {
		return RefuelResult{}, errors.New("native gas quote value exceeds Base ETH safety cap")
	}
	codeBytes, codeErr := baseRPC.CodeAt(ctx, targetContract, nil)
	if codeErr != nil || len(codeBytes) == 0 {
		return RefuelResult{}, errors.New("native gas quote target is not a deployed Base contract")
	}

	gasPrice, gpErr := baseRPC.SuggestGasPrice(ctx)
	if gpErr != nil {
		return RefuelResult{}, fmt.Errorf("suggest Base gas price: %w", gpErr)
	}
	if gasPrice == nil || gasPrice.Sign() <= 0 {
		gasPrice = big.NewInt(1_000_000_000)
	}
	bufferedGasPrice := new(big.Int).Div(new(big.Int).Mul(gasPrice, big.NewInt(hdwallet.DefaultGasBufferPercent)), big.NewInt(100))
	if bufferedGasPrice.Sign() <= 0 {
		bufferedGasPrice = gasPrice
	}

	gasLimit := uint64(180_000)
	if rawGas := strings.TrimSpace(chosen.Gas); rawGas != "" {
		if qGas, ok := new(big.Int).SetString(rawGas, 10); ok && qGas.IsUint64() && qGas.Uint64() > 0 {
			bufferedQ := qGas.Uint64() * 125 / 100
			if bufferedQ > gasLimit {
				gasLimit = bufferedQ
			}
		}
	}
	if est, estErr := baseRPC.EstimateGas(ctx, ethereum.CallMsg{
		From:  hotAddr,
		To:    &targetContract,
		Value: txValue,
		Data:  txData,
	}); estErr == nil && est > 0 {
		bufferedEst := est * 125 / 100
		if bufferedEst > gasLimit {
			gasLimit = bufferedEst
		}
	}
	if gasLimit > 1_500_000 {
		gasLimit = 1_500_000
	}

	l1Fee := hdwallet.EstimateOPStackL1Fee(ctx, baseRPC, BaseChainID, targetContract, txData, gasLimit, bufferedGasPrice)
	execFee := new(big.Int).Add(new(big.Int).Mul(new(big.Int).SetUint64(gasLimit), bufferedGasPrice), l1Fee)
	totalBaseRequired := new(big.Int).Add(txValue, execFee)

	hotBaseBal, balErr := baseRPC.BalanceAt(ctx, hotAddr, nil)
	if balErr != nil {
		return RefuelResult{}, fmt.Errorf("read Base hot wallet balance: %w", balErr)
	}
	if hotBaseBal.Cmp(totalBaseRequired) < 0 {
		return RefuelResult{}, &hdwallet.InsufficientHotGasError{
			ChainID:    BaseChainID,
			ChildHas:   req.ChildHasWei,
			DeficitWei: req.DeficitWei,
			HotBalance: hotBaseBal,
			NeededHot:  totalBaseRequired,
		}
	}

	nonce, nonceErr := baseRPC.PendingNonceAt(ctx, hotAddr)
	if nonceErr != nil {
		return RefuelResult{}, fmt.Errorf("read Base hot wallet nonce: %w", nonceErr)
	}
	tx := types.NewTransaction(nonce, targetContract, txValue, gasLimit, bufferedGasPrice, txData)
	signedTx, signErr := types.SignTx(tx, types.LatestSignerForChainID(big.NewInt(BaseChainID)), hotGasKey)
	if signErr != nil {
		return RefuelResult{}, fmt.Errorf("sign Base cross-chain gas tx: %w", signErr)
	}
	if sendErr := baseRPC.SendTransaction(ctx, signedTx); sendErr != nil {
		return RefuelResult{}, fmt.Errorf("broadcast Base cross-chain gas tx: %w", sendErr)
	}

	targetReady := new(big.Int).Set(req.DeficitWei)
	if req.ChildHasWei != nil && req.ChildHasWei.Sign() > 0 {
		targetReady.Add(targetReady, req.ChildHasWei)
	}
	return RefuelResult{
		Provider:       chosen.Provider,
		BaseTxHash:     signedTx.Hash(),
		SpentBaseWei:   new(big.Int).Set(txValue),
		RequestID:      chosen.RequestID,
		TargetReadyWei: targetReady,
	}, nil
}

// 【功能】获取 Base 原生 ETH 跨链兑换目标链原生 Gas 的可执行路由报价（配置 ZEROX_API_KEY 时优先走 0x v2，否则或失败时自动走免密钥 Relay 协议）
func fetchCrossChainNativeGasQuote(
	ctx context.Context,
	httpClient *http.Client,
	hotAddr, childAddr common.Address,
	targetChainID int64,
	sellWei *big.Int,
) (crossChainGasQuote, error) {
	if zeroXKey := strings.TrimSpace(os.Getenv("ZEROX_API_KEY")); zeroXKey != "" {
		if q, err := quoteViaZeroX(ctx, httpClient, zeroXKey, hotAddr, childAddr, targetChainID, sellWei); err == nil {
			return q, nil
		}
	}
	return quoteViaRelay(ctx, httpClient, hotAddr, childAddr, targetChainID, sellWei)
}

// 【功能】直接调用 zerox.Client 请求 0x Cross-Chain v2 跨链补 Gas 路由报价
func quoteViaZeroX(
	ctx context.Context,
	httpClient *http.Client,
	apiKey string,
	hotAddr, childAddr common.Address,
	targetChainID int64,
	sellWei *big.Int,
) (crossChainGasQuote, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("ZEROX_API_BASE_URL")), "/")
	if baseURL == "" {
		baseURL = "https://api.0x.org"
	}
	zx := zerox.NewClientWithHTTP(zerox.Config{
		APIKey:         apiKey,
		BaseURL:        baseURL,
		RequestTimeout: 12 * time.Second,
	}, httpClient)
	q, err := zx.Quote(ctx, zerox.QuoteRequest{
		OriginChain:        BaseChainID,
		DestinationChain:   targetChainID,
		SellToken:          ZeroXNativeTokenHex,
		BuyToken:           ZeroXNativeTokenHex,
		SellAmount:         sellWei.String(),
		OriginAddress:      hotAddr.Hex(),
		DestinationAddress: childAddr.Hex(),
	})
	if err != nil {
		return crossChainGasQuote{}, err
	}
	minBuy, ok := new(big.Int).SetString(strings.TrimSpace(q.MinBuyAmount), 10)
	if !ok || minBuy.Sign() <= 0 {
		return crossChainGasQuote{}, errors.New("0x returned invalid minBuyAmount")
	}
	return crossChainGasQuote{
		Provider:         "zerox",
		RequestID:        q.QuoteID,
		MinBuyAmountWei:  minBuy,
		AllowanceSpender: q.AllowanceSpender,
		To:               q.Transaction.To,
		Data:             q.Transaction.Data,
		Value:            q.Transaction.Value,
		Gas:              q.Transaction.Gas,
	}, nil
}

// 【功能】通过免 API Key 的 Relay Protocol 官方跨链中继接口请求 Base ETH -> 目标链原生 Gas 报价
func quoteViaRelay(
	ctx context.Context,
	httpClient *http.Client,
	hotAddr, childAddr common.Address,
	targetChainID int64,
	sellWei *big.Int,
) (crossChainGasQuote, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("RELAY_API_BASE_URL")), "/")
	if baseURL == "" {
		baseURL = "https://api.relay.link"
	}
	bodyBytes, err := json.Marshal(map[string]any{
		"user":                hotAddr.Hex(),
		"recipient":           childAddr.Hex(),
		"originChainId":       BaseChainID,
		"destinationChainId":  targetChainID,
		"originCurrency":      ZeroAddressHex,
		"destinationCurrency": ZeroAddressHex,
		"amount":              sellWei.String(),
		"tradeType":           "EXACT_INPUT",
	})
	if err != nil {
		return crossChainGasQuote{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/quote", bytes.NewReader(bodyBytes))
	if err != nil {
		return crossChainGasQuote{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "EvmCryptoHook/2.0")

	resp, err := httpClient.Do(req)
	if err != nil {
		return crossChainGasQuote{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return crossChainGasQuote{}, fmt.Errorf("relay HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}

	var payload struct {
		RequestID string `json:"requestId"`
		Steps     []struct {
			Kind  string `json:"kind"`
			Items []struct {
				Data struct {
					To      string `json:"to"`
					Data    string `json:"data"`
					Value   string `json:"value"`
					Gas     string `json:"gas"`
					ChainID int64  `json:"chainId"`
				} `json:"data"`
			} `json:"items"`
		} `json:"steps"`
		Details struct {
			CurrencyOut struct {
				MinimumAmount string `json:"minimumAmount"`
				Amount        string `json:"amount"`
			} `json:"currencyOut"`
		} `json:"details"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return crossChainGasQuote{}, err
	}
	if len(payload.Steps) != 1 || payload.Steps[0].Kind != "transaction" || len(payload.Steps[0].Items) == 0 {
		return crossChainGasQuote{}, errors.New("relay quote did not return a single direct deposit step")
	}
	txItem := payload.Steps[0].Items[0].Data
	if txItem.ChainID != BaseChainID {
		return crossChainGasQuote{}, errors.New("relay quote origin chain mismatch")
	}
	minStr := strings.TrimSpace(payload.Details.CurrencyOut.MinimumAmount)
	if minStr == "" {
		minStr = strings.TrimSpace(payload.Details.CurrencyOut.Amount)
	}
	minBuy, ok := new(big.Int).SetString(minStr, 10)
	if !ok || minBuy.Sign() <= 0 {
		return crossChainGasQuote{}, errors.New("relay quote returned invalid minimumAmount")
	}
	reqID := strings.TrimSpace(payload.RequestID)
	if reqID == "" {
		reqID = "relay-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	}
	return crossChainGasQuote{
		Provider:        "relay",
		RequestID:       reqID,
		MinBuyAmountWei: minBuy,
		To:              txItem.To,
		Data:            txItem.Data,
		Value:           txItem.Value,
		Gas:             txItem.Gas,
	}, nil
}

// 【功能】查询跨链补 Gas 订单状态（返回 state: pending / success / failed）
func CheckCrossChainGasStatus(
	ctx context.Context,
	httpClient *http.Client,
	provider, originTxHash, requestID string,
) (string, error) {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 8 * time.Second}
	}
	if provider == "zerox" {
		apiKey := strings.TrimSpace(os.Getenv("ZEROX_API_KEY"))
		if apiKey == "" {
			return "pending", nil
		}
		baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("ZEROX_API_BASE_URL")), "/")
		if baseURL == "" {
			baseURL = "https://api.0x.org"
		}
		q := url.Values{
			"originChain":  {strconv.FormatInt(BaseChainID, 10)},
			"originTxHash": {originTxHash},
			"quoteId":      {requestID},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/cross-chain/status?"+q.Encode(), nil)
		if err != nil {
			return "", err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("0x-api-key", apiKey)
		req.Header.Set("0x-version", "v2")
		resp, err := httpClient.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "pending", nil
		}
		var st struct {
			Status string `json:"status"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&st); err != nil {
			return "pending", nil
		}
		switch strings.ToLower(strings.TrimSpace(st.Status)) {
		case "succeeded", "completed", "success", "filled":
			return "success", nil
		case "failed", "refunded", "expired":
			return "failed", nil
		default:
			return "pending", nil
		}
	}

	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("RELAY_API_BASE_URL")), "/")
	if baseURL == "" {
		baseURL = "https://api.relay.link"
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		baseURL+"/intents/status/v2?requestId="+url.QueryEscape(requestID),
		nil,
	)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "EvmCryptoHook/2.0")
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "pending", nil
	}
	var st struct {
		Status string `json:"status"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&st); err != nil {
		return "pending", nil
	}
	switch strings.ToLower(strings.TrimSpace(st.Status)) {
	case "success", "succeeded", "completed", "filled":
		return "success", nil
	case "failure", "failed", "refund", "refunded":
		return "failed", nil
	default:
		return "pending", nil
	}
}

// 【功能】在子钱包稳定币归集完成后将多余的原生 Gas 回收至同链热钱包地址（防倒贴手续费保护）
func ReclaimChildResidualNativeGas(
	ctx context.Context,
	rpc hdwallet.SweepRPC,
	chainID int64,
	childPriv *ecdsa.PrivateKey,
	hotAddr common.Address,
) (common.Hash, *big.Int, bool, error) {
	if rpc == nil || childPriv == nil || hotAddr == (common.Address{}) || chainID <= 0 {
		return common.Hash{}, nil, false, nil
	}
	childAddr := crypto.PubkeyToAddress(childPriv.PublicKey)
	if childAddr == hotAddr {
		return common.Hash{}, nil, false, nil
	}
	bal, err := rpc.BalanceAt(ctx, childAddr, nil)
	if err != nil || bal == nil || bal.Sign() <= 0 {
		return common.Hash{}, nil, false, err
	}
	gasPrice, err := rpc.SuggestGasPrice(ctx)
	if err != nil || gasPrice == nil || gasPrice.Sign() <= 0 {
		return common.Hash{}, nil, false, err
	}
	effectiveGasPrice := new(big.Int).Div(new(big.Int).Mul(gasPrice, big.NewInt(115)), big.NewInt(100))
	if effectiveGasPrice.Sign() <= 0 {
		effectiveGasPrice = big.NewInt(1)
	}
	const nativeTransferGas = uint64(21_000)
	l2Fee := new(big.Int).Mul(effectiveGasPrice, new(big.Int).SetUint64(nativeTransferGas))
	l1Fee := hdwallet.EstimateOPStackL1Fee(ctx, rpc, chainID, hotAddr, nil, nativeTransferGas, effectiveGasPrice)
	totalFee := new(big.Int).Add(l2Fee, l1Fee)
	feeReserve := new(big.Int).Div(new(big.Int).Mul(totalFee, big.NewInt(125)), big.NewInt(100))
	if feeReserve.Sign() <= 0 {
		return common.Hash{}, nil, false, nil
	}
	minReclaimBalance := new(big.Int).Mul(feeReserve, big.NewInt(4))
	if bal.Cmp(minReclaimBalance) <= 0 {
		return common.Hash{}, nil, false, nil
	}
	sendValue := new(big.Int).Sub(bal, feeReserve)
	if sendValue.Sign() <= 0 {
		return common.Hash{}, nil, false, nil
	}
	nonce, err := rpc.PendingNonceAt(ctx, childAddr)
	if err != nil {
		return common.Hash{}, nil, false, err
	}
	unsignedTx := types.NewTx(&types.LegacyTx{
		Nonce:    nonce,
		To:       &hotAddr,
		Value:    sendValue,
		Gas:      nativeTransferGas,
		GasPrice: effectiveGasPrice,
	})
	signedTx, err := types.SignTx(unsignedTx, types.LatestSignerForChainID(big.NewInt(chainID)), childPriv)
	if err != nil {
		return common.Hash{}, nil, false, err
	}
	if err := rpc.SendTransaction(ctx, signedTx); err != nil {
		return common.Hash{}, nil, false, err
	}
	return signedTx.Hash(), sendValue, true, nil
}
