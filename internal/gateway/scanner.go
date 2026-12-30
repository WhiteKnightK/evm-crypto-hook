package gateway

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WhiteKnightK/evm-crypto-hook/internal/cctp"
	"github.com/WhiteKnightK/evm-crypto-hook/internal/gasbridge"
	"github.com/WhiteKnightK/evm-crypto-hook/internal/hdwallet"
	"github.com/WhiteKnightK/evm-crypto-hook/internal/zerox"
	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/shopspring/decimal"
)

type WebhookPayload struct {
	Event           string               `json:"event"`
	OrderID         string               `json:"order_id"`
	MerchantOrderNo string               `json:"merchant_order_no"`
	Status          string               `json:"status"`
	Mode            string               `json:"mode"`
	DepositAddress  string               `json:"deposit_address"`
	BaseAmountUSD   string               `json:"base_amount_usd"`
	PayAmountUSD    string               `json:"pay_amount_usd"`
	PaidAmountUSD   string               `json:"paid_amount_usd"`
	OverpaidUSD     string               `json:"overpaid_usd"`
	DepositCount    int                  `json:"deposit_count"`
	Deposits        []CryptoOrderDeposit `json:"deposits,omitempty"`
	AmountCNY       float64              `json:"amount_cny,omitempty"`
	ChainID         int64                `json:"chain_id"`
	Network         string               `json:"network"`
	TokenSymbol     string               `json:"token_symbol"`
	TxHash          string               `json:"tx_hash"`
	FromAddress     string               `json:"from_address"`
	ExplorerURL     string               `json:"explorer_url,omitempty"`
	PaidAt          int64                `json:"paid_at"`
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

type orderScanCooldownState struct {
	inFlight bool
	lastScan time.Time
	doneCh   chan struct{}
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

	orderScanMu     sync.Mutex
	orderScanMap    map[string]*orderScanCooldownState
	sweepMu         sync.Mutex
	lowGasAlertMu   sync.Mutex
	lastLowGasBucket int64
}

// 【功能】构造多链 Multicall3 扫描、风控校验、Webhook 推送与自动归集后台引擎
func NewEngine(store *Store, webhookSecret string) *Engine {
	eng := &Engine{
		store:         store,
		webhookSecret: webhookSecret,
		screener:      hdwallet.DefaultRiskScreener,
		httpClient:    &http.Client{Timeout: 10 * time.Second},
		clients:       make(map[int64]*ethclient.Client),
		orderScanMap:  make(map[string]*orderScanCooldownState),
	}

	ksPath := strings.TrimSpace(os.Getenv("KEYSTORE_PATH"))
	ksPass := strings.TrimSpace(os.Getenv("KEYSTORE_PASSPHRASE"))
	if ksPass == "" {
		if passFile := strings.TrimSpace(os.Getenv("KEYSTORE_PASSPHRASE_FILE")); passFile != "" {
			if raw, err := os.ReadFile(passFile); err == nil {
				ksPass = strings.TrimRight(string(raw), "\r\n")
			}
		}
	}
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

// 【功能】返回热钱包 Gas 签名地址（未配置时返回空字符串）
func (e *Engine) HotGasWalletAddress() string {
	if e == nil || e.hotGasPriv == nil {
		return ""
	}
	return crypto.PubkeyToAddress(e.hotGasPriv.PublicKey).Hex()
}

// 【功能】返回当前引擎是否已加载 HD 私钥 Keystore 支持自动归集
func (e *Engine) KeystoreLoaded() bool {
	return e != nil && e.acctPriv != nil
}

// 【功能】启动多链余额与日志轮询、成熟订单自动结算、Webhook 重试及自动归集循环
func (e *Engine) Run(ctx context.Context) {
	scanTicker := time.NewTicker(6 * time.Second)
	hookTicker := time.NewTicker(6 * time.Second)
	sweepTicker := time.NewTicker(10 * time.Second)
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

// 【功能】按主备节点顺序连接首个健康可读的 EVM RPC 客户端并返回最新区块高度与备用列表
func (e *Engine) dialHealthyReadClient(ctx context.Context, chain ChainSpec) (*ethclient.Client, uint64, []string, error) {
	endpoints := ResolveChainReadRPCEndpoints(chain)
	if len(endpoints) == 0 {
		return nil, 0, nil, errors.New("no RPC endpoint configured")
	}
	var lastErr error
	for i, ep := range endpoints {
		dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		client, err := ethclient.DialContext(dctx, ep)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		latest, bErr := client.BlockNumber(dctx)
		cancel()
		if bErr != nil || latest == 0 {
			client.Close()
			if bErr != nil {
				lastErr = bErr
			} else {
				lastErr = errors.New("rpc returned zero block height")
			}
			continue
		}
		var fallbacks []string
		if i+1 < len(endpoints) {
			fallbacks = append(fallbacks, endpoints[i+1:]...)
		}
		if i > 0 {
			fallbacks = append(fallbacks, endpoints[:i]...)
		}
		return client, latest, fallbacks, nil
	}
	return nil, 0, nil, lastErr
}

// 【功能】按需获取或复用指定 EVM 链的默认持久化 JSON-RPC 客户端
func (e *Engine) getClient(ctx context.Context, chain ChainSpec) (*ethclient.Client, error) {
	e.rpcMu.Lock()
	if c, ok := e.clients[chain.ChainID]; ok && c != nil {
		e.rpcMu.Unlock()
		return c, nil
	}
	e.rpcMu.Unlock()

	for _, ep := range ResolveChainReadRPCEndpoints(chain) {
		dctx, cancel := context.WithTimeout(ctx, 6*time.Second)
		c, err := ethclient.DialContext(dctx, ep)
		cancel()
		if err == nil {
			e.rpcMu.Lock()
			e.clients[chain.ChainID] = c
			e.rpcMu.Unlock()
			return c, nil
		}
	}
	return nil, errors.New("all RPC endpoints unreachable for chain " + chain.ID)
}

// 【功能】通过 Multicall3 批量读取余额并在主节点限流时自动切换备用节点
func readBalancesWithFallback(
	ctx context.Context,
	primary *ethclient.Client,
	fallbackRPCs []string,
	queries []hdwallet.ERC20BalanceQuery,
) ([]*big.Int, *ethclient.Client, func(), error) {
	noop := func() {}
	bals, err := hdwallet.ReadERC20BalancesBatch(ctx, primary, queries)
	if err == nil {
		return bals, primary, noop, nil
	}
	lastErr := err
	for _, ep := range fallbackRPCs {
		if ctx.Err() != nil {
			break
		}
		fb, dErr := ethclient.DialContext(ctx, ep)
		if dErr != nil {
			lastErr = dErr
			continue
		}
		fbBals, bErr := hdwallet.ReadERC20BalancesBatch(ctx, fb, queries)
		if bErr == nil {
			return fbBals, fb, func() { fb.Close() }, nil
		}
		fb.Close()
		lastErr = bErr
	}
	return nil, primary, noop, lastErr
}

// 【功能】带自适应块窗口折半降级与主备节点切换的 ERC-20 Transfer 日志查询
func filterTransferLogsWithFallback(
	ctx context.Context,
	primary *ethclient.Client,
	fallbackRPCs []string,
	fromBlock, toBlock uint64,
	tokenAddrs []common.Address,
	toTopics []common.Hash,
	initialWindow uint64,
) ([]types.Log, *ethclient.Client, func(), error) {
	noop := func() {}
	logs, err := filterTransferLogsAdaptive(ctx, primary, fromBlock, toBlock, tokenAddrs, toTopics, initialWindow)
	if err == nil {
		return logs, primary, noop, nil
	}
	lastErr := err
	for _, ep := range fallbackRPCs {
		if ctx.Err() != nil {
			break
		}
		fb, dErr := ethclient.DialContext(ctx, ep)
		if dErr != nil {
			lastErr = dErr
			continue
		}
		fbLogs, fErr := filterTransferLogsAdaptive(ctx, fb, fromBlock, toBlock, tokenAddrs, toTopics, initialWindow)
		if fErr == nil {
			return fbLogs, fb, func() { fb.Close() }, nil
		}
		fb.Close()
		lastErr = fErr
	}
	return nil, primary, noop, lastErr
}

// 【功能】按块窗口自适应拆分拉取 ERC-20 Transfer 日志并在窗口过大报错时自动折半重试
func filterTransferLogsAdaptive(
	ctx context.Context,
	client *ethclient.Client,
	fromBlock, toBlock uint64,
	tokenAddrs []common.Address,
	toTopics []common.Hash,
	initialWindow uint64,
) ([]types.Log, error) {
	if fromBlock > toBlock || len(tokenAddrs) == 0 {
		return nil, nil
	}
	if initialWindow == 0 {
		initialWindow = 500
	}
	const minWindow = uint64(15)
	var allLogs []types.Log
	window := initialWindow
	cur := fromBlock

	for cur <= toBlock {
		if err := ctx.Err(); err != nil {
			return allLogs, err
		}
		end := cur + window - 1
		if end > toBlock || end < cur {
			end = toBlock
		}
		topics := [][]common.Hash{{hdwallet.ERC20TransferTopic}}
		if len(toTopics) > 0 {
			topics = [][]common.Hash{{hdwallet.ERC20TransferTopic}, nil, toTopics}
		}
		part, err := client.FilterLogs(ctx, ethereum.FilterQuery{
			FromBlock: new(big.Int).SetUint64(cur),
			ToBlock:   new(big.Int).SetUint64(end),
			Addresses: tokenAddrs,
			Topics:    topics,
		})
		if err != nil {
			msg := strings.ToLower(err.Error())
			if strings.Contains(msg, "429") || strings.Contains(msg, "rate limit") || strings.Contains(msg, "too many requests") {
				return allLogs, err
			}
			if window > minWindow {
				window /= 2
				if window < minWindow {
					window = minWindow
				}
				continue
			}
			return allLogs, err
		}
		allLogs = append(allLogs, part...)
		cur = end + 1
	}
	return allLogs, nil
}

// 【功能】按订单维度带并发合并与冷却节流地并发扫描全部启用链上的实时余额与转账日志
func (e *Engine) ScanOrderDeposits(ctx context.Context, merchantOrderNo string, force bool) {
	ord, ok := e.store.GetOrderByMerchantNo(merchantOrderNo)
	if !ok || !common.IsHexAddress(ord.DepositAddress) {
		return
	}
	cooldown := 8 * time.Second
	if force {
		cooldown = 500 * time.Millisecond
	}

	e.orderScanMu.Lock()
	st, exists := e.orderScanMap[merchantOrderNo]
	if !exists {
		st = &orderScanCooldownState{}
		e.orderScanMap[merchantOrderNo] = st
	}
	if st.inFlight {
		waitCh := st.doneCh
		e.orderScanMu.Unlock()
		select {
		case <-waitCh:
		case <-ctx.Done():
		}
		return
	}
	if !st.lastScan.IsZero() && time.Since(st.lastScan) < cooldown {
		e.orderScanMu.Unlock()
		return
	}
	st.inFlight = true
	st.doneCh = make(chan struct{})
	doneCh := st.doneCh
	e.orderScanMu.Unlock()

	defer func() {
		e.orderScanMu.Lock()
		st.inFlight = false
		st.lastScan = time.Now()
		close(doneCh)
		e.orderScanMu.Unlock()
	}()

	cfg := e.store.GetRuntimeConfig()
	chains := ResolveActiveChains(cfg.EnabledChains)
	if len(chains) == 0 {
		return
	}

	var wg sync.WaitGroup
	for _, ch := range chains {
		wg.Add(1)
		go func(chain ChainSpec) {
			defer wg.Done()
			e.scanSingleOrderOnChain(ctx, ord, chain)
		}(ch)
	}
	wg.Wait()
}

// 【功能】在单条 EVM 链上推进该订单未确认存款并通过 Multicall3 实时余额探测发现多链分笔入账
func (e *Engine) scanSingleOrderOnChain(ctx context.Context, ord CryptoOrder, chain ChainSpec) {
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	client, latest, fallbacks, err := e.dialHealthyReadClient(cctx, chain)
	if err != nil {
		return
	}
	defer client.Close()

	e.advanceOrderDetectedDepositsOnChain(cctx, client, ord, chain, latest)

	if ord.Mode != string(ModeHDXPub) {
		return
	}

	depositAddr := common.HexToAddress(ord.DepositAddress)
	queries := make([]hdwallet.ERC20BalanceQuery, len(chain.Tokens))
	for i, tok := range chain.Tokens {
		queries[i] = hdwallet.ERC20BalanceQuery{
			Token: common.HexToAddress(tok.Address),
			Owner: depositAddr,
		}
	}
	balances, activeClient, closeActive, bErr := readBalancesWithFallback(cctx, client, fallbacks, queries)
	defer closeActive()
	if bErr != nil || len(balances) != len(chain.Tokens) {
		return
	}

	minUSD := decimal.RequireFromString(MinValidDepositUSD)
	tokenByAddr := make(map[common.Address]TokenSpec, len(chain.Tokens))
	var unaccountedAddrs []common.Address
	liveByToken := make(map[common.Address]*big.Int)

	for i, tok := range chain.Tokens {
		bal := balances[i]
		if bal == nil || bal.Sign() <= 0 {
			continue
		}
		tokAddr := common.HexToAddress(tok.Address)
		tokenByAddr[tokAddr] = tok
		liveByToken[tokAddr] = bal
		accounted := e.store.SumUnsweptOrderDepositAtomic(ord.OrderID, chain.ChainID, tok.Address)
		if bal.Cmp(accounted) <= 0 {
			continue
		}
		diff := new(big.Int).Sub(bal, accounted)
		if AtomicToUSD(diff, tok.Decimals).LessThan(minUSD) {
			continue
		}
		unaccountedAddrs = append(unaccountedAddrs, tokAddr)
	}
	if len(unaccountedAddrs) == 0 {
		return
	}

	toTopic := common.BytesToHash(depositAddr.Bytes())
	const maxLookback = uint64(10000)
	const chunkSpan = uint64(1000)
	minFloor := uint64(1)
	if latest > maxLookback {
		minFloor = latest - maxLookback
	}
	endBlock := latest

	for endBlock >= minFloor {
		if cctx.Err() != nil {
			break
		}
		startBlock := uint64(1)
		if endBlock > chunkSpan {
			startBlock = endBlock - chunkSpan + 1
		}
		if startBlock < minFloor {
			startBlock = minFloor
		}
		logs, logClient, closeLog, lErr := filterTransferLogsWithFallback(
			cctx, activeClient, fallbacks, startBlock, endBlock, unaccountedAddrs, []common.Hash{toTopic}, 500,
		)
		for _, lg := range logs {
			parsed, valid := hdwallet.ParseTransferLog(lg)
			if !valid || parsed.To != depositAddr {
				continue
			}
			tok, ok := tokenByAddr[parsed.TokenAddress]
			if !ok {
				continue
			}
			usd := AtomicToUSD(parsed.Amount, tok.Decimals)
			if usd.LessThan(minUSD) {
				continue
			}
			rcpt, rErr := logClient.TransactionReceipt(cctx, parsed.TxHash)
			if rErr != nil || rcpt == nil || rcpt.Status == 0 || rcpt.BlockNumber == nil {
				continue
			}
			actualBlock := rcpt.BlockNumber.Uint64()
			var confs uint64 = 1
			if latest >= actualBlock {
				confs = latest - actualBlock + 1
			}
			risk := e.screener.ScreenAddress(cctx, chain.ChainID, parsed.From.Hex(), nil)
			_, _, _ = e.store.MatchAndRecordTransfer(TransferObservation{
				TargetMerchantNo:      ord.MerchantOrderNo,
				ChainID:               chain.ChainID,
				Network:               chain.ID,
				TokenSymbol:           tok.Symbol,
				TokenAddress:          tok.Address,
				TokenDecimals:         tok.Decimals,
				TxHash:                parsed.TxHash.Hex(),
				LogIndex:              int(parsed.LogIndex),
				BlockNumber:           actualBlock,
				Confirmations:         confs,
				RequiredConfirmations: chain.RequiredConfirmations,
				ExplorerURL:           chain.ExplorerTxURL + parsed.TxHash.Hex(),
				FromAddress:           parsed.From.Hex(),
				ToAddress:             parsed.To.Hex(),
				AmountAtomic:          parsed.Amount,
				AmountUSD:             usd,
				RiskBlocked:           risk.Blocked,
				RiskReason:            risk.Reason,
			})
		}
		closeLog()
		if lErr != nil {
			break
		}
		stillMissing := false
		for _, tokAddr := range unaccountedAddrs {
			tok := tokenByAddr[tokAddr]
			if liveByToken[tokAddr].Cmp(e.store.SumUnsweptOrderDepositAtomic(ord.OrderID, chain.ChainID, tok.Address)) > 0 {
				stillMissing = true
				break
			}
		}
		if !stillMissing || startBlock <= minFloor || startBlock <= 1 {
			break
		}
		endBlock = startBlock - 1
	}

	for _, tokAddr := range unaccountedAddrs {
		tok := tokenByAddr[tokAddr]
		liveBal := liveByToken[tokAddr]
		accounted := e.store.SumUnsweptOrderDepositAtomic(ord.OrderID, chain.ChainID, tok.Address)
		if liveBal.Cmp(accounted) <= 0 {
			continue
		}
		residual := new(big.Int).Sub(liveBal, accounted)
		if AtomicToUSD(residual, tok.Decimals).LessThan(minUSD) {
			continue
		}
		confirmedSafe := chain.RequiredConfirmations <= 1
		if !confirmedSafe && latest+1 >= chain.RequiredConfirmations {
			safeBlock := latest - chain.RequiredConfirmations + 1
			if safeBal, sErr := hdwallet.ReadERC20BalanceAt(cctx, activeClient, tokAddr, depositAddr, new(big.Int).SetUint64(safeBlock)); sErr == nil && safeBal != nil {
				if new(big.Int).Sub(safeBal, accounted).Cmp(residual) >= 0 {
					confirmedSafe = true
				}
			}
		}
		_, _, _ = e.store.ReconcileBalanceAnchorDeposit(ord.MerchantOrderNo, chain, tok, liveBal, latest, confirmedSafe)
	}
}

// 【功能】推进单笔订单在指定链上处于 detected 状态的存款区块确认数
func (e *Engine) advanceOrderDetectedDepositsOnChain(
	ctx context.Context,
	client *ethclient.Client,
	ord CryptoOrder,
	chain ChainSpec,
	latest uint64,
) {
	depositAddr := common.HexToAddress(ord.DepositAddress)
	for _, dep := range ord.Deposits {
		if dep.ChainID != chain.ChainID || dep.Status != "detected" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(dep.TxHash), "0x") {
			rcpt, err := client.TransactionReceipt(ctx, common.HexToHash(dep.TxHash))
			if errors.Is(err, ethereum.NotFound) {
				if dep.BlockNumber > 0 && latest > dep.BlockNumber+12 {
					e.store.MarkDepositFailed(dep.ID, "transaction missing after reorganization")
				}
				continue
			}
			if err != nil || rcpt == nil || rcpt.BlockNumber == nil {
				continue
			}
			if rcpt.Status == 0 {
				e.store.MarkDepositFailed(dep.ID, "transaction reverted on-chain")
				continue
			}
			txBlock := rcpt.BlockNumber.Uint64()
			var confs uint64 = 1
			if latest >= txBlock {
				confs = latest - txBlock + 1
			}
			updated, justPaid, uErr := e.store.MatchAndRecordTransfer(TransferObservation{
				TargetMerchantNo:      ord.MerchantOrderNo,
				ChainID:               chain.ChainID,
				Network:               chain.ID,
				TokenSymbol:           dep.TokenSymbol,
				TokenAddress:          dep.TokenAddress,
				TokenDecimals:         dep.TokenDecimals,
				TxHash:                dep.TxHash,
				LogIndex:              dep.LogIndex,
				BlockNumber:           txBlock,
				Confirmations:         confs,
				RequiredConfirmations: chain.RequiredConfirmations,
				ExplorerURL:           dep.ExplorerURL,
			})
			if uErr == nil && justPaid {
				go e.deliverSingleWebhook(context.Background(), updated)
				go e.processAutoSweeps(context.Background())
			}
		} else if strings.HasPrefix(dep.TxHash, "anc:") && common.IsHexAddress(dep.TokenAddress) {
			tokAddr := common.HexToAddress(dep.TokenAddress)
			if latest+1 >= chain.RequiredConfirmations {
				safeBlock := latest - chain.RequiredConfirmations + 1
				if safeBal, sErr := hdwallet.ReadERC20BalanceAt(ctx, client, tokAddr, depositAddr, new(big.Int).SetUint64(safeBlock)); sErr == nil && safeBal != nil {
					want, ok := new(big.Int).SetString(dep.AmountAtomic, 10)
					if ok && safeBal.Cmp(want) >= 0 {
						updated, justPaid, uErr := e.store.MatchAndRecordTransfer(TransferObservation{
							TargetMerchantNo:      ord.MerchantOrderNo,
							ChainID:               chain.ChainID,
							Network:               chain.ID,
							TokenSymbol:           dep.TokenSymbol,
							TokenAddress:          dep.TokenAddress,
							TokenDecimals:         dep.TokenDecimals,
							TxHash:                dep.TxHash,
							LogIndex:              dep.LogIndex,
							BlockNumber:           dep.BlockNumber,
							Confirmations:         chain.RequiredConfirmations,
							RequiredConfirmations: chain.RequiredConfirmations,
						})
						if uErr == nil && justPaid {
							go e.deliverSingleWebhook(context.Background(), updated)
							go e.processAutoSweeps(context.Background())
						}
					}
				}
			}
		}
	}
}

// 【功能】用户点击确认结算时强制扫描全部启用链并执行订单金额充足性校验、Webhook 回调与归集推进
func (e *Engine) ConfirmOrder(ctx context.Context, merchantOrderNo string) (CryptoOrder, SettlementCheckResult, error) {
	if _, ok := e.store.GetOrderByMerchantNo(merchantOrderNo); !ok {
		return CryptoOrder{}, SettlementCheckResult{}, os.ErrNotExist
	}
	e.ScanOrderDeposits(ctx, merchantOrderNo, true)
	updated, res, err := e.store.ConfirmOrderSettlement(merchantOrderNo)
	if err != nil {
		return CryptoOrder{}, SettlementCheckResult{}, err
	}
	if res.JustPaid || (res.Enough && !updated.WebhookDelivered) {
		go e.deliverSingleWebhook(context.Background(), updated)
	}
	if res.Enough {
		go e.processAutoSweeps(context.Background())
	}
	return updated, res, nil
}

// 【功能】后台定时扫描活跃订单的新增转账、推进区块确认并对确认满 15 秒的足额订单自动兜底结算
func (e *Engine) scanAllChains(ctx context.Context) {
	watchOrders, err := e.store.ListWatchableOrders()
	if err != nil || len(watchOrders) == 0 {
		return
	}

	var hdOrders []CryptoOrder
	recipientSet := make(map[common.Address]struct{})
	for _, ord := range watchOrders {
		if !common.IsHexAddress(ord.DepositAddress) {
			continue
		}
		recipientSet[common.HexToAddress(ord.DepositAddress)] = struct{}{}
		if ord.Mode == string(ModeHDXPub) {
			hdOrders = append(hdOrders, ord)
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
			e.scanSingleChainBackground(ctx, chain, recipientTopics, watchOrders, hdOrders)
		}(ch)
	}
	wg.Wait()

	newlyPaid := e.store.AutoSettleMatureReadyOrders(15)
	for _, ord := range newlyPaid {
		go e.deliverSingleWebhook(context.Background(), ord)
	}
	if len(newlyPaid) > 0 {
		go e.processAutoSweeps(context.Background())
	}
}

// 【功能】后台在单条链上推进所有活跃订单的确认进度，并用批量 Multicall3 探测 HD 地址余额与增量日志
func (e *Engine) scanSingleChainBackground(
	ctx context.Context,
	chain ChainSpec,
	recipientTopics []common.Hash,
	watchOrders []CryptoOrder,
	hdOrders []CryptoOrder,
) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	client, head, fallbacks, err := e.dialHealthyReadClient(cctx, chain)
	if err != nil {
		return
	}
	defer client.Close()

	for _, ord := range watchOrders {
		e.advanceOrderDetectedDepositsOnChain(cctx, client, ord, chain, head)
	}

	if len(hdOrders) > 0 {
		var queries []hdwallet.ERC20BalanceQuery
		type qMeta struct {
			ord CryptoOrder
			tok TokenSpec
		}
		var metas []qMeta
		for _, ord := range hdOrders {
			owner := common.HexToAddress(ord.DepositAddress)
			for _, tok := range chain.Tokens {
				queries = append(queries, hdwallet.ERC20BalanceQuery{
					Token: common.HexToAddress(tok.Address),
					Owner: owner,
				})
				metas = append(metas, qMeta{ord: ord, tok: tok})
			}
		}
		if bals, _, closeFn, bErr := readBalancesWithFallback(cctx, client, fallbacks, queries); bErr == nil && len(bals) == len(metas) {
			closeFn()
			minUSD := decimal.RequireFromString(MinValidDepositUSD)
			needsOrderScan := make(map[string]CryptoOrder)
			for i, m := range metas {
				if bals[i] == nil || bals[i].Sign() <= 0 {
					continue
				}
				accounted := e.store.SumUnsweptOrderDepositAtomic(m.ord.OrderID, chain.ChainID, m.tok.Address)
				if bals[i].Cmp(accounted) > 0 {
					diff := new(big.Int).Sub(bals[i], accounted)
					if AtomicToUSD(diff, m.tok.Decimals).GreaterThanOrEqual(minUSD) {
						needsOrderScan[m.ord.MerchantOrderNo] = m.ord
					}
				}
			}
			for _, ord := range needsOrderScan {
				e.scanSingleOrderOnChain(cctx, ord, chain)
			}
		} else if closeFn != nil {
			closeFn()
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

	logs, logClient, closeLog, err := filterTransferLogsWithFallback(cctx, client, fallbacks, fromBlock, head, tokenAddrs, recipientTopics, 450)
	defer closeLog()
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
		rcpt, rErr := logClient.TransactionReceipt(cctx, parsed.TxHash)
		if rErr != nil || rcpt == nil || rcpt.Status == 0 || rcpt.BlockNumber == nil {
			continue
		}
		actualBlock := rcpt.BlockNumber.Uint64()
		usd := AtomicToUSD(parsed.Amount, tok.Decimals)
		var confs uint64 = 1
		if head >= actualBlock {
			confs = head - actualBlock + 1
		}

		risk := e.screener.ScreenAddress(cctx, chain.ChainID, parsed.From.Hex(), nil)
		updated, justPaid, matchErr := e.store.MatchAndRecordTransfer(TransferObservation{
			ChainID:               chain.ChainID,
			Network:               chain.ID,
			TokenSymbol:           tok.Symbol,
			TokenAddress:          tok.Address,
			TokenDecimals:         tok.Decimals,
			TxHash:                parsed.TxHash.Hex(),
			LogIndex:              int(parsed.LogIndex),
			BlockNumber:           actualBlock,
			Confirmations:         confs,
			RequiredConfirmations: chain.RequiredConfirmations,
			ExplorerURL:           chain.ExplorerTxURL + parsed.TxHash.Hex(),
			FromAddress:           parsed.From.Hex(),
			ToAddress:             parsed.To.Hex(),
			AmountAtomic:          parsed.Amount,
			AmountUSD:             usd,
			RiskBlocked:           risk.Blocked,
			RiskReason:            risk.Reason,
		})
		if matchErr == nil && justPaid {
			go e.deliverSingleWebhook(context.Background(), updated)
			go e.processAutoSweeps(context.Background())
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

// 【功能】签名并向商户回调地址发送支付成功 Webhook（附带实付总额、超付金额与多链存款明细）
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
		OverpaidUSD:     ord.OverpaidUSD,
		DepositCount:    ord.DepositCount,
		Deposits:        ord.Deposits,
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
	req.Header.Set("User-Agent", "EvmCryptoHook/2.0")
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

// 【功能】根据前端钱包连接器提交的 tx_hash 即时拉取链上回执、累加分笔入账并在足额时自动结算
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
	client, head, _, err := e.dialHealthyReadClient(cctx, *targetChain)
	if err != nil {
		return ord, err
	}
	defer client.Close()

	hash := common.HexToHash(strings.TrimSpace(txHash))
	rcpt, err := client.TransactionReceipt(cctx, hash)
	if err != nil || rcpt == nil || rcpt.Status != 1 || rcpt.BlockNumber == nil {
		return ord, nil
	}
	if ord.CreatedAt > 60 {
		hdr, hErr := client.HeaderByNumber(cctx, rcpt.BlockNumber)
		if hErr != nil || hdr == nil || int64(hdr.Time) < ord.CreatedAt-60 {
			return ord, nil
		}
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

	var latestOrder CryptoOrder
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
			TargetMerchantNo:      merchantOrderNo,
			ChainID:               targetChain.ChainID,
			Network:               targetChain.ID,
			TokenSymbol:           tok.Symbol,
			TokenAddress:          tok.Address,
			TokenDecimals:         tok.Decimals,
			TxHash:                hash.Hex(),
			LogIndex:              int(parsed.LogIndex),
			BlockNumber:           txBlock,
			Confirmations:         confs,
			RequiredConfirmations: targetChain.RequiredConfirmations,
			ExplorerURL:           targetChain.ExplorerTxURL + hash.Hex(),
			FromAddress:           parsed.From.Hex(),
			ToAddress:             parsed.To.Hex(),
			AmountAtomic:          parsed.Amount,
			AmountUSD:             usd,
			RiskBlocked:           risk.Blocked,
			RiskReason:            risk.Reason,
			AutoSettleIfEnough:    true,
		})
		if matchErr == nil && updated.OrderID != "" {
			latestOrder = updated
			if justPaid {
				go e.deliverSingleWebhook(context.Background(), updated)
				go e.processAutoSweeps(context.Background())
			}
		}
	}

	if latestOrder.OrderID != "" {
		return latestOrder, nil
	}
	fresh, _ := e.store.GetOrderByMerchantNo(merchantOrderNo)
	return fresh, nil
}

// 【功能】读取 Base 主热钱包实时原生 ETH 余额与缺 Gas 预警状态
func (e *Engine) InspectBaseHotWallet(ctx context.Context) map[string]any {
	hotAddr := e.HotGasWalletAddress()
	out := map[string]any{
		"hot_wallet_address": hotAddr,
		"keystore_loaded":    e.KeystoreLoaded(),
		"primary_chain_id":   gasbridge.BaseChainID,
		"primary_network":    "base",
		"native_symbol":      "ETH",
		"balance_wei":        "0",
		"balance_eth":        "0.000000",
		"low_gas_warning":    hotAddr == "",
	}
	if hotAddr == "" {
		return out
	}
	baseChain, ok := FindBuiltinChain(gasbridge.BaseChainID)
	if !ok {
		return out
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	client, _, _, err := e.dialHealthyReadClient(rctx, baseChain)
	if err != nil {
		out["error"] = err.Error()
		return out
	}
	defer client.Close()
	bal, bErr := client.BalanceAt(rctx, common.HexToAddress(hotAddr), nil)
	if bErr != nil || bal == nil {
		if bErr != nil {
			out["error"] = bErr.Error()
		}
		return out
	}
	ethDec := decimal.NewFromBigInt(bal, -18)
	out["balance_wei"] = bal.String()
	out["balance_eth"] = ethDec.StringFixed(6)
	out["low_gas_warning"] = bal.Cmp(big.NewInt(500_000_000_000_000)) < 0
	return out
}

// 【功能】当 Base 主热钱包缺原生 ETH Gas 时按 2 小时去重向商户回调推送 hot_gas.low 告警通知
func (e *Engine) notifyHotWalletLowBaseGas(ctx context.Context, b SweepTargetBucket, neededWei, hasWei *big.Int) {
	if b.NotifyURL == "" {
		return
	}
	curBucket := time.Now().UTC().Unix() / 7200
	e.lowGasAlertMu.Lock()
	if e.lastLowGasBucket == curBucket {
		e.lowGasAlertMu.Unlock()
		return
	}
	e.lastLowGasBucket = curBucket
	e.lowGasAlertMu.Unlock()

	payload := map[string]any{
		"event":              "hot_gas.low",
		"merchant_order_no":  b.MerchantOrderNo,
		"hot_wallet_address": e.HotGasWalletAddress(),
		"primary_chain_id":   gasbridge.BaseChainID,
		"primary_network":    "Base (Chain 8453)",
		"target_network":     b.Network,
		"token_symbol":       b.TokenSymbol,
		"amount_usd":         b.TotalUSD,
		"has_base_eth":       decimal.NewFromBigInt(hasWei, -18).StringFixed(6),
		"needed_base_eth":    decimal.NewFromBigInt(neededWei, -18).StringFixed(6),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig := SignWebhookPayload(e.webhookSecret, ts, raw)
	rctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, b.NotifyURL, bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "EvmCryptoHook/2.0")
	req.Header.Set("X-Crypto-Timestamp", ts)
	req.Header.Set("X-Crypto-Signature", sig)
	resp, err := e.httpClient.Do(req)
	if err == nil && resp != nil {
		_ = resp.Body.Close()
	}
}

// 【功能】手动或定时触发多链 HD 子地址稳定币归集至主金库地址（单 Base 热钱包自动跨链补全链 Gas + 余量回收）
func (e *Engine) TriggerAutoSweep(ctx context.Context) int {
	return e.processAutoSweeps(ctx)
}

// 【功能】全自动归集状态机：支持同链补 Gas、Base 主池跨链直补全链子钱包 Gas、CCTP/0x/直转归集与残余 Gas 回收
func (e *Engine) processAutoSweeps(ctx context.Context) int {
	if e.acctPriv == nil {
		return 0
	}
	if !e.sweepMu.TryLock() {
		return 0
	}
	defer e.sweepMu.Unlock()

	cfg := e.store.GetRuntimeConfig()
	if !common.IsHexAddress(cfg.TreasuryAddress) || common.HexToAddress(cfg.TreasuryAddress) == (common.Address{}) {
		return 0
	}
	treasury := common.HexToAddress(cfg.TreasuryAddress)
	buckets, err := e.store.ListSweepableBuckets()
	if err != nil || len(buckets) == 0 {
		return 0
	}

	var cctpClient *cctp.Client
	if cctpCfg, cErr := cctp.LoadConfigFromEnv(); cErr == nil {
		cctpClient = cctp.NewClient(cctpCfg)
	}
	var zeroxClient *zerox.Client
	if zxCfg, zErr := zerox.LoadConfigFromEnv(); zErr == nil {
		zeroxClient = zerox.NewClient(zxCfg)
	}
	consolidateToBase := strings.EqualFold(strings.TrimSpace(os.Getenv("SWEEP_CONSOLIDATE_TO_BASE_USDC")), "true")
	baseUSDCAddr := "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"

	hotChainBusy := make(map[int64]bool)
	childChainBusy := make(map[string]bool)
	for _, b := range buckets {
		childKey := strconv.FormatInt(b.ChainID, 10) + ":" + strings.ToLower(b.DepositAddress)
		if b.SweepStatus == "sweeping_gas" || b.SweepStatus == "gas_topped_up" {
			if isCross, _, _, _ := gasbridge.ParseQuoteMeta(b.GasQuoteMeta); isCross {
				hotChainBusy[gasbridge.BaseChainID] = true
			} else {
				hotChainBusy[b.ChainID] = true
			}
			childChainBusy[childKey] = true
		} else if b.SweepStatus == "sweeping_transfer" {
			childChainBusy[childKey] = true
		}
	}

	baseChain, hasBaseChain := FindBuiltinChain(gasbridge.BaseChainID)
	var hotAddr common.Address
	if e.hotGasPriv != nil {
		hotAddr = crypto.PubkeyToAddress(e.hotGasPriv.PublicKey)
	}

	sweptCount := 0
	for _, b := range buckets {
		if b.DerivationIndex < 0 || !common.IsHexAddress(b.TokenAddress) || !common.IsHexAddress(b.DepositAddress) {
			continue
		}
		chain, ok := FindBuiltinChain(b.ChainID)
		if !ok {
			continue
		}
		client, err := e.getClient(ctx, chain)
		if err != nil {
			continue
		}
		tokAddr := common.HexToAddress(b.TokenAddress)
		childAddr := common.HexToAddress(b.DepositAddress)
		childKey := strconv.FormatInt(b.ChainID, 10) + ":" + strings.ToLower(b.DepositAddress)

		if (b.SweepStatus == "sweeping_gas" || b.SweepStatus == "gas_topped_up") && b.GasTopupTxHash != "" {
			if isCross, prov, reqID, targetReadyWei := gasbridge.ParseQuoteMeta(b.GasQuoteMeta); isCross {
				if !hasBaseChain {
					continue
				}
				baseClient, bErr := e.getClient(ctx, baseChain)
				if bErr != nil {
					continue
				}
				rctx, rcancel := context.WithTimeout(ctx, 8*time.Second)
				baseRcpt, rErr := baseClient.TransactionReceipt(rctx, common.HexToHash(b.GasTopupTxHash))
				rcancel()
				if rErr != nil || baseRcpt == nil {
					continue
				}
				if baseRcpt.Status == 0 {
					delete(hotChainBusy, gasbridge.BaseChainID)
					delete(childChainBusy, childKey)
					e.store.UpdateBucketSweepDetail(b.OrderID, b.ChainID, b.TokenAddress, BucketSweepUpdate{
						SweepStatus:  "sweep_failed",
						LastError:    "Base cross-chain gas transaction reverted",
						ClearGasMeta: true,
					})
					continue
				}
				delete(hotChainBusy, gasbridge.BaseChainID)

				bctx, bcancel := context.WithTimeout(ctx, 6*time.Second)
				childNative, balErr := client.BalanceAt(bctx, childAddr, nil)
				bcancel()
				arrived := balErr == nil && childNative != nil && targetReadyWei != nil && targetReadyWei.Sign() > 0 && childNative.Cmp(targetReadyWei) >= 0
				if !arrived && reqID != "" {
					stCtx, stCancel := context.WithTimeout(ctx, 6*time.Second)
					st, stErr := gasbridge.CheckCrossChainGasStatus(stCtx, e.httpClient, prov, b.GasTopupTxHash, reqID)
					stCancel()
					if stErr == nil {
						if st == "success" && balErr == nil && childNative != nil && childNative.Sign() > 0 {
							arrived = true
						} else if st == "failed" {
							delete(childChainBusy, childKey)
							e.store.UpdateBucketSweepDetail(b.OrderID, b.ChainID, b.TokenAddress, BucketSweepUpdate{
								SweepStatus:  "sweep_failed",
								LastError:    "cross-chain gas delivery failed or refunded",
								ClearGasMeta: true,
							})
							continue
						}
					}
				}
				if !arrived {
					continue
				}
				e.store.UpdateBucketSweepDetail(b.OrderID, b.ChainID, b.TokenAddress, BucketSweepUpdate{
					SweepStatus:  "ready_to_sweep",
					ClearGasMeta: true,
				})
				b.SweepStatus = "ready_to_sweep"
				delete(childChainBusy, childKey)
			} else {
				rctx, rcancel := context.WithTimeout(ctx, 6*time.Second)
				rcpt, rErr := client.TransactionReceipt(rctx, common.HexToHash(b.GasTopupTxHash))
				rcancel()
				if rErr != nil || rcpt == nil {
					continue
				}
				delete(hotChainBusy, b.ChainID)
				delete(childChainBusy, childKey)
				if rcpt.Status == 0 {
					e.store.UpdateBucketSweepDetail(b.OrderID, b.ChainID, b.TokenAddress, BucketSweepUpdate{
						SweepStatus:  "sweep_failed",
						LastError:    "same-chain gas top-up transaction reverted",
						ClearGasMeta: true,
					})
					continue
				}
				e.store.UpdateBucketSweepDetail(b.OrderID, b.ChainID, b.TokenAddress, BucketSweepUpdate{
					SweepStatus:  "ready_to_sweep",
					ClearGasMeta: true,
				})
				b.SweepStatus = "ready_to_sweep"
			}
		}

		if b.SweepStatus == "sweeping_transfer" && b.SweepTxHash != "" {
			rctx, rcancel := context.WithTimeout(ctx, 6*time.Second)
			rcpt, rErr := client.TransactionReceipt(rctx, common.HexToHash(b.SweepTxHash))
			rcancel()
			if rErr != nil || rcpt == nil {
				continue
			}
			delete(childChainBusy, childKey)
			if rcpt.Status != 1 {
				e.store.UpdateBucketSweepDetail(b.OrderID, b.ChainID, b.TokenAddress, BucketSweepUpdate{
					SweepStatus: "sweep_failed",
					LastError:   "ERC-20 sweep transaction reverted on-chain",
				})
				continue
			}
			e.store.UpdateBucketSweepDetail(b.OrderID, b.ChainID, b.TokenAddress, BucketSweepUpdate{
				SweepStatus: "swept",
				SweepTxHash: b.SweepTxHash,
			})
			sweptCount++
			if hotAddr != (common.Address{}) {
				if childNode, dErr := e.acctPriv.DeriveChild(uint32(b.DerivationIndex)); dErr == nil {
					if childPriv, kErr := childNode.ECDSAPrivateKey(); kErr == nil {
						recCtx, recCancel := context.WithTimeout(ctx, 8*time.Second)
						_, _, _, _ = gasbridge.ReclaimChildResidualNativeGas(recCtx, client, b.ChainID, childPriv, hotAddr)
						recCancel()
					}
					childNode.Zero()
				}
			}
			continue
		}

		if childChainBusy[childKey] || hotChainBusy[b.ChainID] {
			continue
		}

		bal, err := hdwallet.ReadERC20Balance(ctx, client, tokAddr, childAddr)
		if err != nil {
			continue
		}
		if bal == nil || bal.Sign() <= 0 {
			e.store.UpdateBucketSweepDetail(b.OrderID, b.ChainID, b.TokenAddress, BucketSweepUpdate{
				SweepStatus: "swept",
			})
			continue
		}

		decimals := 6
		for _, t := range chain.Tokens {
			if strings.EqualFold(t.Address, b.TokenAddress) {
				decimals = t.Decimals
				break
			}
		}
		minSweep, _ := decimal.NewFromString(chain.MinSweepUSD)
		liveUSD := AtomicToUSD(bal, decimals)
		if minSweep.IsPositive() && liveUSD.LessThan(minSweep) {
			continue
		}

		childNode, err := e.acctPriv.DeriveChild(uint32(b.DerivationIndex))
		if err != nil {
			continue
		}
		childECDSA, err := childNode.ECDSAPrivateKey()
		if err != nil {
			childNode.Zero()
			continue
		}

		var res hdwallet.SweepResult
		var sweepErr error
		sctx, cancel := context.WithTimeout(ctx, 20*time.Second)

		sourceDomain, canCCTP := cctp.DomainForChain(chain.ChainID)
		if consolidateToBase && chain.ChainID != gasbridge.BaseChainID && strings.EqualFold(b.TokenSymbol, "USDC") && canCCTP && cctpClient != nil {
			refundAddr := treasury.Hex()
			if hotAddr != (common.Address{}) {
				refundAddr = hotAddr.Hex()
			}
			if quote, qErr := cctpClient.Quote(sctx, sourceDomain, cctp.BaseDomain, bal.String()); qErr == nil {
				if messengerHex, calldataHex, feeStr, bErr := cctp.BuildDepositTransaction(bal.String(), cctp.BaseDomain, treasury.Hex(), tokAddr.Hex(), refundAddr, quote); bErr == nil {
					if burnData, decErr := hdwallet.DecodeCalldataHex(calldataHex); decErr == nil {
						feeWei, _ := new(big.Int).SetString(feeStr, 10)
						res, sweepErr = hdwallet.ExecuteOnDemandCCTPSweep(sctx, client, e.hotGasPriv, childECDSA, hdwallet.CCTPSweepRequest{
							ChainID:          chain.ChainID,
							TokenAddress:     tokAddr,
							ChildAddress:     childAddr,
							TokenMessenger:   common.HexToAddress(messengerHex),
							AmountAtomic:     bal,
							BurnCalldata:     burnData,
							CCTPFeeWei:       feeWei,
							GasTopupCount:    b.GasTopupAttempts,
							MaxGasTopups:     hdwallet.DefaultMaxGasTopupAttempts,
							UnlimitedApprove: true,
						})
					}
				}
			}
		} else if consolidateToBase && chain.ChainID != gasbridge.BaseChainID && zeroxClient != nil {
			if quote, qErr := zeroxClient.Quote(sctx, zerox.QuoteRequest{
				OriginChain:        chain.ChainID,
				DestinationChain:   gasbridge.BaseChainID,
				SellToken:          tokAddr.Hex(),
				BuyToken:           baseUSDCAddr,
				SellAmount:         bal.String(),
				OriginAddress:      childAddr.Hex(),
				DestinationAddress: treasury.Hex(),
			}); qErr == nil {
				if txData, decErr := hdwallet.DecodeCalldataHex(quote.Transaction.Data); decErr == nil && common.IsHexAddress(quote.Transaction.To) {
					valWei, _ := new(big.Int).SetString(quote.Transaction.Value, 10)
					spender := common.HexToAddress(quote.Transaction.To)
					if common.IsHexAddress(quote.AllowanceSpender) {
						spender = common.HexToAddress(quote.AllowanceSpender)
					}
					res, sweepErr = hdwallet.ExecuteOnDemandCCTPSweep(sctx, client, e.hotGasPriv, childECDSA, hdwallet.CCTPSweepRequest{
						ChainID:          chain.ChainID,
						TokenAddress:     tokAddr,
						ChildAddress:     childAddr,
						TokenMessenger:   common.HexToAddress(quote.Transaction.To),
						AllowanceSpender: spender,
						AmountAtomic:     bal,
						BurnCalldata:     txData,
						CCTPFeeWei:       valWei,
						MinBurnGas:       450_000,
						GasTopupCount:    b.GasTopupAttempts,
						MaxGasTopups:     hdwallet.DefaultMaxGasTopupAttempts,
						UnlimitedApprove: true,
					})
				}
			}
		}

		if res.Action == "" && sweepErr == nil {
			res, sweepErr = hdwallet.ExecuteOnDemandSweep(sctx, client, e.hotGasPriv, childECDSA, hdwallet.SweepRequest{
				ChainID:         chain.ChainID,
				TokenAddress:    tokAddr,
				ChildAddress:    childAddr,
				TreasuryAddress: treasury,
				AmountAtomic:    bal,
				GasTopupCount:   b.GasTopupAttempts,
				MaxGasTopups:    hdwallet.DefaultMaxGasTopupAttempts,
			})
		}
		cancel()
		childNode.Zero()

		if sweepErr != nil {
			var insuffErr *hdwallet.InsufficientHotGasError
			if errors.As(sweepErr, &insuffErr) && chain.ChainID != gasbridge.BaseChainID && hasBaseChain && e.hotGasPriv != nil {
				if hotChainBusy[gasbridge.BaseChainID] {
					continue
				}
				baseClient, bErr := e.getClient(ctx, baseChain)
				if bErr == nil {
					refCtx, refCancel := context.WithTimeout(ctx, 15*time.Second)
					refRes, refErr := gasbridge.ExecuteBaseCrossChainGasRefuel(refCtx, baseClient, e.httpClient, e.hotGasPriv, gasbridge.RefuelRequest{
						TargetChainID:    chain.ChainID,
						ChildAddress:     childAddr,
						ChildHasWei:      insuffErr.ChildHas,
						DeficitWei:       insuffErr.DeficitWei,
						DepositAmountUSD: liveUSD,
						GasTopupAttempts: b.GasTopupAttempts,
					})
					refCancel()
					if refErr == nil {
						hotChainBusy[gasbridge.BaseChainID] = true
						childChainBusy[childKey] = true
						e.store.UpdateBucketSweepDetail(b.OrderID, b.ChainID, b.TokenAddress, BucketSweepUpdate{
							SweepStatus:    "sweeping_gas",
							GasTopupTxHash: refRes.BaseTxHash.Hex(),
							GasQuoteMeta:   gasbridge.FormatQuoteMeta(refRes.Provider, refRes.RequestID, refRes.TargetReadyWei),
							IncGasAttempt:  true,
						})
						continue
					}
					sweepErr = refErr
				}
			}

			var baseShortage *hdwallet.InsufficientHotGasError
			if errors.As(sweepErr, &baseShortage) && baseShortage.ChainID == gasbridge.BaseChainID {
				e.notifyHotWalletLowBaseGas(ctx, b, baseShortage.NeededHot, baseShortage.HotBalance)
			}
			if errors.Is(sweepErr, hdwallet.ErrGasTopupLimitExceeded) {
				e.store.UpdateBucketSweepDetail(b.OrderID, b.ChainID, b.TokenAddress, BucketSweepUpdate{
					SweepStatus: "sweep_failed",
					LastError:   sweepErr.Error(),
				})
			} else {
				e.store.UpdateBucketSweepDetail(b.OrderID, b.ChainID, b.TokenAddress, BucketSweepUpdate{
					SweepStatus: b.SweepStatus,
					LastError:   sweepErr.Error(),
				})
			}
			continue
		}

		switch res.Action {
		case "gas_topup":
			hotChainBusy[chain.ChainID] = true
			childChainBusy[childKey] = true
			e.store.UpdateBucketSweepDetail(b.OrderID, b.ChainID, b.TokenAddress, BucketSweepUpdate{
				SweepStatus:    "sweeping_gas",
				GasTopupTxHash: res.GasTopupTxHash.Hex(),
				IncGasAttempt:  true,
			})
		case "cctp_approve":
			childChainBusy[childKey] = true
		case "swept", "cctp_burn":
			childChainBusy[childKey] = true
			e.store.UpdateBucketSweepDetail(b.OrderID, b.ChainID, b.TokenAddress, BucketSweepUpdate{
				SweepStatus: "sweeping_transfer",
				SweepTxHash: res.SweepTxHash.Hex(),
			})
		}
	}
	return sweptCount
}
