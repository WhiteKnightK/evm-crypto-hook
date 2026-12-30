package gateway

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WhiteKnightK/evm-crypto-hook/internal/hdwallet"
	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

type WebhookPayload struct {
	Event           string  `json:"event"`
	OrderID         string  `json:"order_id"`
	MerchantOrderNo string  `json:"merchant_order_no"`
	Status          string  `json:"status"`
	Mode            string  `json:"mode"`
	DepositAddress  string  `json:"deposit_address"`
	BaseAmountUSD   string  `json:"base_amount_usd"`
	PayAmountUSD    string  `json:"pay_amount_usd"`
	PaidAmountUSD   string  `json:"paid_amount_usd"`
	AmountCNY       float64 `json:"amount_cny,omitempty"`
	ChainID         int64   `json:"chain_id"`
	Network         string  `json:"network"`
	TokenSymbol     string  `json:"token_symbol"`
	TxHash          string  `json:"tx_hash"`
	FromAddress     string  `json:"from_address"`
	ExplorerURL     string  `json:"explorer_url,omitempty"`
	PaidAt          int64   `json:"paid_at"`
}

// 【功能】计算标准 HMAC-SHA256 Webhook 签名（timestamp + "." + rawBody）
func SignWebhookPayload(secret, timestamp string, rawBody []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte("."))
	_, _ = mac.Write(rawBody)
	return hex.EncodeToString(mac.Sum(nil))
}

// 【功能】恒定时间校验 HMAC-SHA256 Webhook 签名
func VerifyWebhookSignature(secret, timestamp string, rawBody []byte, signature string) bool {
	if secret == "" || timestamp == "" || signature == "" {
		return false
	}
	expected := SignWebhookPayload(secret, timestamp, rawBody)
	return hmac.Equal([]byte(strings.ToLower(strings.TrimSpace(signature))), []byte(expected))
}

type Engine struct {
	store         *Store
	webhookSecret string
	screener      *hdwallet.AddressRiskScreener
	httpClient    *http.Client

	acctPriv   *hdwallet.ExtendedKey
	hotGasPriv *ecdsa.PrivateKey

	rpcMu   sync.Mutex
	clients map[int64]*ethclient.Client
}

// 【功能】构造链上扫描、风控校验、Webhook 推送与自动归集后台引擎
func NewEngine(store *Store, webhookSecret string) *Engine {
	eng := &Engine{
		store:         store,
		webhookSecret: webhookSecret,
		screener:      hdwallet.DefaultRiskScreener,
		httpClient:    &http.Client{Timeout: 10 * time.Second},
		clients:       make(map[int64]*ethclient.Client),
	}

	ksPath := strings.TrimSpace(os.Getenv("KEYSTORE_PATH"))
	ksPass := strings.TrimSpace(os.Getenv("KEYSTORE_PASSPHRASE"))
	if ksPath != "" && ksPass != "" {
		if acctPriv, _, err := hdwallet.LoadAccountPrivateKeyFromFile(ksPath, ksPass); err == nil {
			eng.acctPriv = acctPriv
			log.Printf("[evm-crypto-hook] loaded encrypted keystore for on-demand auto-sweep")
		} else {
			log.Printf("[evm-crypto-hook] warning: failed to load keystore (%v); auto-sweep disabled", err)
		}
	}

	hotHex := strings.TrimPrefix(strings.TrimSpace(os.Getenv("HOT_GAS_PRIVATE_KEY")), "0x")
	if hotHex != "" {
		if pk, err := crypto.HexToECDSA(hotHex); err == nil {
			eng.hotGasPriv = pk
		} else {
			log.Printf("[evm-crypto-hook] warning: invalid HOT_GAS_PRIVATE_KEY")
		}
	}
	return eng
}

// 【功能】启动多链区块日志轮询、Webhook 异步重试与自动归集协程循环
func (e *Engine) Run(ctx context.Context) {
	scanTicker := time.NewTicker(5 * time.Second)
	hookTicker := time.NewTicker(6 * time.Second)
	sweepTicker := time.NewTicker(15 * time.Second)
	defer scanTicker.Stop()
	defer hookTicker.Stop()
	defer sweepTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-scanTicker.C:
			e.scanAllChains(ctx)
		case <-hookTicker.C:
			e.dispatchPendingWebhooks(ctx)
		case <-sweepTicker.C:
			e.processAutoSweeps(ctx)
		}
	}
}

// 【功能】按需获取或复用指定 EVM 链的 JSON-RPC 客户端连接
func (e *Engine) getClient(ctx context.Context, chain ChainSpec) (*ethclient.Client, error) {
	e.rpcMu.Lock()
	if c, ok := e.clients[chain.ChainID]; ok && c != nil {
		e.rpcMu.Unlock()
		return c, nil
	}
	e.rpcMu.Unlock()

	dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	c, err := ethclient.DialContext(dctx, ResolveChainRPC(chain))
	if err != nil {
		return nil, err
	}
	e.rpcMu.Lock()
	e.clients[chain.ChainID] = c
	e.rpcMu.Unlock()
	return c, nil
}

// 【功能】仅在存在活跃待支付或确认中订单时并发扫描各启用 EVM 链的稳定币入账日志
func (e *Engine) scanAllChains(ctx context.Context) {
	watchOrders, err := e.store.ListWatchableOrders()
	if err != nil || len(watchOrders) == 0 {
		return
	}

	recipientSet := make(map[common.Address]struct{})
	var confirmingOrders []CryptoOrder
	for _, ord := range watchOrders {
		if common.IsHexAddress(ord.DepositAddress) {
			recipientSet[common.HexToAddress(ord.DepositAddress)] = struct{}{}
		}
		if ord.Status == "confirming" && ord.TxHash != "" {
			confirmingOrders = append(confirmingOrders, ord)
		}
	}
	if len(recipientSet) == 0 {
		return
	}

	var recipientTopics []common.Hash
	for addr := range recipientSet {
		recipientTopics = append(recipientTopics, common.BytesToHash(addr.Bytes()))
	}

	cfg := e.store.GetRuntimeConfig()
	chains := ResolveActiveChains(cfg.EnabledChains)

	var wg sync.WaitGroup
	for _, ch := range chains {
		wg.Add(1)
		go func(chain ChainSpec) {
			defer wg.Done()
			e.scanSingleChain(ctx, chain, recipientTopics, confirmingOrders)
		}(ch)
	}
	wg.Wait()
}

// 【功能】扫描单条 EVM 链的新区块 ERC-20 Transfer 日志并推进确认数
func (e *Engine) scanSingleChain(
	ctx context.Context,
	chain ChainSpec,
	recipientTopics []common.Hash,
	confirmingOrders []CryptoOrder,
) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	client, err := e.getClient(cctx, chain)
	if err != nil {
		return
	}
	head, err := client.BlockNumber(cctx)
	if err != nil || head == 0 {
		return
	}

	for _, ord := range confirmingOrders {
		if ord.DetectedChainID != chain.ChainID {
			continue
		}
		rcpt, err := client.TransactionReceipt(cctx, common.HexToHash(ord.TxHash))
		if err != nil || rcpt == nil || rcpt.Status != 1 || rcpt.BlockNumber == nil {
			continue
		}
		txBlock := rcpt.BlockNumber.Uint64()
		var confs uint64 = 1
		if head >= txBlock {
			confs = head - txBlock + 1
		}
		updated, justPaid, err := e.store.MatchAndRecordTransfer(TransferObservation{
			ChainID:               chain.ChainID,
			Network:               chain.ID,
			TokenSymbol:           ord.DetectedToken,
			TxHash:                ord.TxHash,
			LogIndex:              ord.LogIndex,
			BlockNumber:           txBlock,
			Confirmations:         confs,
			RequiredConfirmations: chain.RequiredConfirmations,
			ExplorerURL:           ord.ExplorerURL,
		})
		if err == nil && justPaid {
			go e.deliverSingleWebhook(context.Background(), updated)
		}
	}

	fromBlock, ok := e.store.GetChainCursor(chain.ChainID)
	if !ok {
		if head > 25 {
			fromBlock = head - 25
		} else {
			fromBlock = 1
		}
	} else {
		fromBlock++
	}
	if fromBlock > head {
		return
	}
	if head-fromBlock > 450 {
		fromBlock = head - 450
	}

	tokenByAddr := make(map[common.Address]TokenSpec, len(chain.Tokens))
	var tokenAddrs []common.Address
	for _, t := range chain.Tokens {
		addr := common.HexToAddress(t.Address)
		tokenByAddr[addr] = t
		tokenAddrs = append(tokenAddrs, addr)
	}

	logs, err := client.FilterLogs(cctx, ethereum.FilterQuery{
		FromBlock: new(big.Int).SetUint64(fromBlock),
		ToBlock:   new(big.Int).SetUint64(head),
		Addresses: tokenAddrs,
		Topics: [][]common.Hash{
			{hdwallet.ERC20TransferTopic},
			nil,
			recipientTopics,
		},
	})
	if err != nil {
		return
	}

	for _, lg := range logs {
		parsed, valid := hdwallet.ParseTransferLog(lg)
		if !valid {
			continue
		}
		tok, supported := tokenByAddr[parsed.TokenAddress]
		if !supported {
			continue
		}
		usd := AtomicToUSD(parsed.Amount, tok.Decimals)
		var confs uint64 = 1
		if head >= parsed.BlockNumber {
			confs = head - parsed.BlockNumber + 1
		}

		risk := e.screener.ScreenAddress(cctx, chain.ChainID, parsed.From.Hex(), nil)
		updated, justPaid, err := e.store.MatchAndRecordTransfer(TransferObservation{
			ChainID:               chain.ChainID,
			Network:               chain.ID,
			TokenSymbol:           tok.Symbol,
			TxHash:                parsed.TxHash.Hex(),
			LogIndex:              int(parsed.LogIndex),
			BlockNumber:           parsed.BlockNumber,
			Confirmations:         confs,
			RequiredConfirmations: chain.RequiredConfirmations,
			ExplorerURL:           chain.ExplorerTxURL + parsed.TxHash.Hex(),
			FromAddress:           parsed.From.Hex(),
			ToAddress:             parsed.To.Hex(),
			AmountUSD:             usd,
			RiskBlocked:           risk.Blocked,
			RiskReason:            risk.Reason,
		})
		if err == nil && justPaid {
			go e.deliverSingleWebhook(context.Background(), updated)
		}
	}

	e.store.SaveChainCursor(chain.ChainID, head)
}

// 【功能】扫描并补发尚未投递成功的已支付订单 Webhook
func (e *Engine) dispatchPendingWebhooks(ctx context.Context) {
	list, err := e.store.ListPendingWebhooks()
	if err != nil {
		return
	}
	for _, ord := range list {
		e.deliverSingleWebhook(ctx, ord)
	}
}

// 【功能】签名并向商户回调地址发送单笔支付成功 Webhook
func (e *Engine) deliverSingleWebhook(ctx context.Context, ord CryptoOrder) {
	if ord.NotifyURL == "" || ord.Status != "paid" {
		return
	}
	payload := WebhookPayload{
		Event:           "order.paid",
		OrderID:         ord.OrderID,
		MerchantOrderNo: ord.MerchantOrderNo,
		Status:          "paid",
		Mode:            ord.Mode,
		DepositAddress:  ord.DepositAddress,
		BaseAmountUSD:   ord.BaseAmountUSD,
		PayAmountUSD:    ord.PayAmountUSD,
		PaidAmountUSD:   ord.PaidAmountUSD,
		AmountCNY:       ord.AmountCNY,
		ChainID:         ord.DetectedChainID,
		Network:         ord.DetectedNetwork,
		TokenSymbol:     ord.DetectedToken,
		TxHash:          ord.TxHash,
		FromAddress:     ord.FromAddress,
		ExplorerURL:     ord.ExplorerURL,
		PaidAt:          ord.PaidAt,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig := SignWebhookPayload(e.webhookSecret, ts, raw)

	rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, ord.NotifyURL, bytes.NewReader(raw))
	if err != nil {
		e.store.MarkWebhookAttempt(ord.OrderID, false)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "EvmCryptoHook/1.0")
	req.Header.Set("X-Crypto-Timestamp", ts)
	req.Header.Set("X-Crypto-Signature", sig)

	resp, err := e.httpClient.Do(req)
	if err != nil {
		e.store.MarkWebhookAttempt(ord.OrderID, false)
		return
	}
	defer resp.Body.Close()
	delivered := resp.StatusCode >= 200 && resp.StatusCode < 300
	e.store.MarkWebhookAttempt(ord.OrderID, delivered)
}

// 【功能】根据前端钱包提交的 tx_hash 即时拉取链上回执并严校验官方代币合约、收款地址与实付金额
func (e *Engine) VerifySubmittedTx(
	ctx context.Context,
	merchantOrderNo string,
	chainID int64,
	txHash string,
) (CryptoOrder, error) {
	ord, ok := e.store.GetOrderByMerchantNo(merchantOrderNo)
	if !ok {
		return CryptoOrder{}, os.ErrNotExist
	}
	if ord.Status == "paid" {
		return ord, nil
	}

	cfg := e.store.GetRuntimeConfig()
	chains := ResolveActiveChains(cfg.EnabledChains)
	var targetChain *ChainSpec
	for i := range chains {
		if chains[i].ChainID == chainID {
			targetChain = &chains[i]
			break
		}
	}
	if targetChain == nil {
		return ord, nil
	}

	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	client, err := e.getClient(cctx, *targetChain)
	if err != nil {
		return ord, err
	}

	hash := common.HexToHash(strings.TrimSpace(txHash))
	rcpt, err := client.TransactionReceipt(cctx, hash)
	if err != nil || rcpt == nil {
		return ord, nil
	}
	if rcpt.Status != 1 || rcpt.BlockNumber == nil {
		return ord, nil
	}

	head, err := client.BlockNumber(cctx)
	if err != nil || head == 0 {
		head = rcpt.BlockNumber.Uint64()
	}
	txBlock := rcpt.BlockNumber.Uint64()
	var confs uint64 = 1
	if head >= txBlock {
		confs = head - txBlock + 1
	}

	tokenByAddr := make(map[common.Address]TokenSpec, len(targetChain.Tokens))
	for _, t := range targetChain.Tokens {
		tokenByAddr[common.HexToAddress(t.Address)] = t
	}
	expectedTo := common.HexToAddress(ord.DepositAddress)

	for _, lg := range rcpt.Logs {
		if lg == nil {
			continue
		}
		parsed, valid := hdwallet.ParseTransferLog(*lg)
		if !valid || parsed.To != expectedTo {
			continue
		}
		tok, supported := tokenByAddr[parsed.TokenAddress]
		if !supported {
			continue
		}
		usd := AtomicToUSD(parsed.Amount, tok.Decimals)
		risk := e.screener.ScreenAddress(cctx, targetChain.ChainID, parsed.From.Hex(), nil)
		updated, justPaid, matchErr := e.store.MatchAndRecordTransfer(TransferObservation{
			ChainID:               targetChain.ChainID,
			Network:               targetChain.ID,
			TokenSymbol:           tok.Symbol,
			TxHash:                hash.Hex(),
			LogIndex:              int(parsed.LogIndex),
			BlockNumber:           txBlock,
			Confirmations:         confs,
			RequiredConfirmations: targetChain.RequiredConfirmations,
			ExplorerURL:           targetChain.ExplorerTxURL + hash.Hex(),
			FromAddress:           parsed.From.Hex(),
			ToAddress:             parsed.To.Hex(),
			AmountUSD:             usd,
			RiskBlocked:           risk.Blocked,
			RiskReason:            risk.Reason,
		})
		if matchErr == nil && updated.OrderID != "" {
			if justPaid {
				go e.deliverSingleWebhook(context.Background(), updated)
			}
			return updated, nil
		}
	}

	fresh, _ := e.store.GetOrderByMerchantNo(merchantOrderNo)
	return fresh, nil
}

// 【功能】在 HD 模式下按需补充原生 Gas 并自动将子地址稳定币归集至主金库地址
func (e *Engine) processAutoSweeps(ctx context.Context) {
	if e.acctPriv == nil {
		return
	}
	cfg := e.store.GetRuntimeConfig()
	if !common.IsHexAddress(cfg.TreasuryAddress) || common.HexToAddress(cfg.TreasuryAddress) == (common.Address{}) {
		return
	}
	treasury := common.HexToAddress(cfg.TreasuryAddress)
	orders, err := e.store.ListSweepableOrders()
	if err != nil || len(orders) == 0 {
		return
	}

	chainByID := make(map[int64]ChainSpec)
	for _, ch := range BuiltinChains {
		chainByID[ch.ChainID] = ch
	}

	for _, ord := range orders {
		if ord.DerivationIndex < 0 {
			continue
		}
		chain, ok := chainByID[ord.DetectedChainID]
		if !ok {
			continue
		}
		var tokAddr common.Address
		for _, t := range chain.Tokens {
			if strings.EqualFold(t.Symbol, ord.DetectedToken) {
				tokAddr = common.HexToAddress(t.Address)
				break
			}
		}
		if tokAddr == (common.Address{}) {
			continue
		}
		client, err := e.getClient(ctx, chain)
		if err != nil {
			continue
		}
		childNode, err := e.acctPriv.DeriveChild(uint32(ord.DerivationIndex))
		if err != nil {
			continue
		}
		childECDSA, err := childNode.ECDSAPrivateKey()
		if err != nil {
			childNode.Zero()
			continue
		}
		childAddr := common.HexToAddress(ord.DepositAddress)
		bal, err := hdwallet.ReadERC20Balance(ctx, client, tokAddr, childAddr)
		if err != nil || bal.Sign() <= 0 {
			childNode.Zero()
			if err == nil && bal != nil && bal.Sign() == 0 {
				e.store.UpdateSweepState(ord.OrderID, "swept", "", false)
			}
			continue
		}

		sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		res, sweepErr := hdwallet.ExecuteOnDemandSweep(sctx, client, e.hotGasPriv, childECDSA, hdwallet.SweepRequest{
			ChainID:         chain.ChainID,
			TokenAddress:    tokAddr,
			ChildAddress:    childAddr,
			TreasuryAddress: treasury,
			AmountAtomic:    bal,
			GasTopupCount:   ord.GasTopupAttempts,
			MaxGasTopups:    hdwallet.DefaultMaxGasTopupAttempts,
		})
		cancel()
		childNode.Zero()

		if sweepErr != nil {
			continue
		}
		if res.Action == "gas_topup" {
			e.store.UpdateSweepState(ord.OrderID, "gas_topped_up", "", true)
		} else if res.Action == "swept" {
			e.store.UpdateSweepState(ord.OrderID, "swept", res.SweepTxHash.Hex(), false)
		}
	}
}
