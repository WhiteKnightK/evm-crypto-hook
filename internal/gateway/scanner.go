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

	"github.com/WhiteKnightK/evm-crypto-hook/internal/hdwallet"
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

	orderScanMu  sync.Mutex
	orderScanMap map[string]*orderScanCooldownState
	sweepMu      sync.Mutex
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
		if builtin, found := FindBuiltinChain(chainID); found {
			targetChain = &builtin
		} else {
			return ord, nil
		}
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

// 【功能】手动或定时触发多链 HD 子地址稳定币归集至主金库地址（支持跨多条链分笔收款逐桶归集）
func (e *Engine) TriggerAutoSweep(ctx context.Context) int {
	return e.processAutoSweeps(ctx)
}

// 【功能】遍历所有待归集的（子地址 + 链 + 代币）收款桶，按需补充原生 Gas 并全额归集至主金库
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

	sweptCount := 0
	for _, b := range buckets {
		if b.DerivationIndex < 0 || !common.IsHexAddress(b.TokenAddress) || !common.IsHexAddress(b.DepositAddress) {
			continue
		}
		chain, ok := FindBuiltinChain(b.ChainID)
		if !ok {
			continue
		}
		minSweep, _ := decimal.NewFromString(chain.MinSweepUSD)
		client, err := e.getClient(ctx, chain)
		if err != nil {
			continue
		}
		tokAddr := common.HexToAddress(b.TokenAddress)
		childAddr := common.HexToAddress(b.DepositAddress)
		bal, err := hdwallet.ReadERC20Balance(ctx, client, tokAddr, childAddr)
		if err != nil {
			continue
		}
		if bal == nil || bal.Sign() <= 0 {
			e.store.UpdateBucketSweepState(b.OrderID, b.ChainID, b.TokenAddress, "swept", "", false)
			continue
		}

		decimals := 6
		for _, t := range chain.Tokens {
			if strings.EqualFold(t.Address, b.TokenAddress) {
				decimals = t.Decimals
				break
			}
		}
		if minSweep.IsPositive() && AtomicToUSD(bal, decimals).LessThan(minSweep) {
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

		sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		res, sweepErr := hdwallet.ExecuteOnDemandSweep(sctx, client, e.hotGasPriv, childECDSA, hdwallet.SweepRequest{
			ChainID:         chain.ChainID,
			TokenAddress:    tokAddr,
			ChildAddress:    childAddr,
			TreasuryAddress: treasury,
			AmountAtomic:    bal,
			GasTopupCount:   b.GasTopupAttempts,
			MaxGasTopups:    hdwallet.DefaultMaxGasTopupAttempts,
		})
		cancel()
		childNode.Zero()

		if sweepErr != nil {
			continue
		}
		if res.Action == "gas_topup" {
			e.store.UpdateBucketSweepState(b.OrderID, b.ChainID, b.TokenAddress, "gas_topped_up", "", true)
		} else if res.Action == "swept" {
			e.store.UpdateBucketSweepState(b.OrderID, b.ChainID, b.TokenAddress, "swept", res.SweepTxHash.Hex(), false)
			sweptCount++
		}
	}
	return sweptCount
}
