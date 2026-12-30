package hdwallet

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

var (
	// [原注释] ERC20TransferTopic 是 keccak256("Transfer(address,address,uint256)")。
	ERC20TransferTopic = crypto.Keccak256Hash([]byte("Transfer(address,address,uint256)"))
	Multicall3Address  = common.HexToAddress("0xcA11bde05977b3631167028862bE2a173976CA11")

	erc20TransferSelector  = crypto.Keccak256([]byte("transfer(address,uint256)"))[:4]
	erc20BalanceOfSelector = crypto.Keccak256([]byte("balanceOf(address)"))[:4]
	opStackGetL1FeeSelect  = crypto.Keccak256([]byte("getL1Fee(bytes)"))[:4]
	opStackGasOracleAddr   = common.HexToAddress("0x420000000000000000000000000000000000000F")
	multicall3ABI          = mustParseMulticall3ABI()

	ErrGasTopupLimitExceeded = errors.New("hdwallet: gas top-up retry limit exceeded")
	ErrInsufficientHotGas    = errors.New("hdwallet: hot gas wallet has insufficient native balance")
	ErrInvalidSweepRequest   = errors.New("hdwallet: invalid sweep request")
)

// InsufficientHotGasError wraps ErrInsufficientHotGas and exposes the child address native Wei balance and deficit.
type InsufficientHotGasError struct {
	ChainID    int64
	ChildHas   *big.Int
	DeficitWei *big.Int
	HotBalance *big.Int
	NeededHot  *big.Int
}

// 【功能】格式化热钱包原生 Gas 余额不足错误详情
func (e *InsufficientHotGasError) Error() string {
	if e == nil {
		return ErrInsufficientHotGas.Error()
	}
	return fmt.Sprintf("%s: hot=%v need=%v deficit=%v", ErrInsufficientHotGas.Error(), e.HotBalance, e.NeededHot, e.DeficitWei)
}

// 【功能】暴露底层哨兵错误以兼容 errors.Is 判定
func (e *InsufficientHotGasError) Unwrap() error {
	return ErrInsufficientHotGas
}

const (
	DefaultMaxGasTopupAttempts = 5
	DefaultGasBufferPercent    = 120
	defaultERC20TransferGas        = uint64(85000)
	nativeTransferGasLimit         = uint64(21000)
	arbitrumNativeTransferGasFloor = uint64(250000)
	minOPStackL1ReserveWei     = int64(20_000_000_000_000) // 0.00002 ETH floor for OP Stack L1 data fee
)

// SweepRPC abstracts the minimal Ethereum JSON-RPC surface required for on-demand gas top-up and sweeping.
type SweepRPC interface {
	BalanceAt(ctx context.Context, account common.Address, blockNumber *big.Int) (*big.Int, error)
	PendingNonceAt(ctx context.Context, account common.Address) (uint64, error)
	SuggestGasPrice(ctx context.Context) (*big.Int, error)
	EstimateGas(ctx context.Context, msg ethereum.CallMsg) (uint64, error)
	SendTransaction(ctx context.Context, tx *types.Transaction) error
	CallContract(ctx context.Context, msg ethereum.CallMsg, blockNumber *big.Int) ([]byte, error)
}

// SweepRequest describes a single ERC-20 sweep from a derived child deposit address to a fixed treasury.
type SweepRequest struct {
	ChainID         int64
	TokenAddress    common.Address
	ChildAddress    common.Address
	TreasuryAddress common.Address
	AmountAtomic    *big.Int
	GasTopupCount   int
	MaxGasTopups    int
}

// SweepResult captures whether a gas top-up or the actual ERC-20 sweep transaction was broadcast.
type SweepResult struct {
	Action         string
	GasTopupTxHash common.Hash
	GasTopupWei    *big.Int
	SweepTxHash    common.Hash
}

// ParsedTransferLog represents a decoded ERC-20 Transfer(from, to, value) log.
type ParsedTransferLog struct {
	TokenAddress common.Address
	From         common.Address
	To           common.Address
	Amount       *big.Int
	TxHash       common.Hash
	LogIndex     uint
	BlockNumber  uint64
	BlockHash    common.Hash
}

// 【功能】构造标准 ERC-20 transfer(address,uint256) 调用数据
func EncodeERC20Transfer(to common.Address, amount *big.Int) []byte {
	data := make([]byte, 4+32+32)
	copy(data[0:4], erc20TransferSelector)
	copy(data[4+12:4+32], to.Bytes())
	if amount != nil && amount.Sign() > 0 {
		amount.FillBytes(data[36:68])
	}
	return data
}

// 【功能】构造标准 ERC-20 balanceOf(address) 只读调用数据
func EncodeERC20BalanceOf(owner common.Address) []byte {
	data := make([]byte, 4+32)
	copy(data[0:4], erc20BalanceOfSelector)
	copy(data[4+12:4+32], owner.Bytes())
	return data
}

// 【功能】解析 ERC-20 Transfer 日志为发送方、接收方与原子数量
func ParseTransferLog(lg types.Log) (ParsedTransferLog, bool) {
	if lg.Removed || len(lg.Topics) < 3 || lg.Topics[0] != ERC20TransferTopic || len(lg.Data) != 32 {
		return ParsedTransferLog{}, false
	}
	amount := new(big.Int).SetBytes(lg.Data)
	if amount.Sign() <= 0 {
		return ParsedTransferLog{}, false
	}
	return ParsedTransferLog{
		TokenAddress: lg.Address,
		From:         common.BytesToAddress(lg.Topics[1].Bytes()),
		To:           common.BytesToAddress(lg.Topics[2].Bytes()),
		Amount:       amount,
		TxHash:       lg.TxHash,
		LogIndex:     lg.Index,
		BlockNumber:  lg.BlockNumber,
		BlockHash:    lg.BlockHash,
	}, true
}

// 【功能】查询任意地址在链上的 ERC-20 代币实时余额
func ReadERC20Balance(ctx context.Context, rpc SweepRPC, token, owner common.Address) (*big.Int, error) {
	return ReadERC20BalanceAt(ctx, rpc, token, owner, nil)
}

// 【功能】查询任意地址在指定区块高度（nil 为最新块）上的 ERC-20 代币余额
func ReadERC20BalanceAt(ctx context.Context, rpc SweepRPC, token, owner common.Address, blockNumber *big.Int) (*big.Int, error) {
	raw, err := rpc.CallContract(ctx, ethereum.CallMsg{
		To:   &token,
		Data: EncodeERC20BalanceOf(owner),
	}, blockNumber)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return big.NewInt(0), nil
	}
	return new(big.Int).SetBytes(raw), nil
}

// 【功能】描述单笔待批量查询的 ERC-20 代币与持有地址组合
type ERC20BalanceQuery struct {
	Token common.Address
	Owner common.Address
}

type multicall3Call3 struct {
	Target       common.Address
	AllowFailure bool
	CallData     []byte
}

type multicall3Result struct {
	Success    bool
	ReturnData []byte
}

const maxMulticall3BatchSize = 200

// 【功能】初始化标准 Multicall3 aggregate3 方法 ABI 定义
func mustParseMulticall3ABI() abi.ABI {
	const rawABI = `[{"inputs":[{"components":[{"internalType":"address","name":"target","type":"address"},{"internalType":"bool","name":"allowFailure","type":"bool"},{"internalType":"bytes","name":"callData","type":"bytes"}],"internalType":"struct Multicall3.Call3[]","name":"calls","type":"tuple[]"}],"name":"aggregate3","outputs":[{"components":[{"internalType":"bool","name":"success","type":"bool"},{"internalType":"bytes","name":"returnData","type":"bytes"}],"internalType":"struct Multicall3.Result[]","name":"returnData","type":"tuple[]"}],"stateMutability":"payable","type":"function"}]`
	parsed, err := abi.JSON(strings.NewReader(rawABI))
	if err != nil {
		panic(fmt.Sprintf("parse multicall3 ABI: %v", err))
	}
	return parsed
}

// 【功能】编码 Multicall3 aggregate3 批量只读调用数据
func EncodeMulticall3BalanceBatch(queries []ERC20BalanceQuery) ([]byte, error) {
	calls := make([]multicall3Call3, len(queries))
	for i, q := range queries {
		calls[i] = multicall3Call3{
			Target:       q.Token,
			AllowFailure: true,
			CallData:     EncodeERC20BalanceOf(q.Owner),
		}
	}
	return multicall3ABI.Pack("aggregate3", calls)
}

// 【功能】通过标准 Multicall3 单次 eth_call 批量查询多组 ERC-20 余额，并在节点或目标链不支持时自动降级为单笔查询
func ReadERC20BalancesBatch(ctx context.Context, rpc SweepRPC, queries []ERC20BalanceQuery) ([]*big.Int, error) {
	if len(queries) == 0 {
		return nil, nil
	}
	if rpc == nil {
		return nil, ErrInvalidSweepRequest
	}
	if len(queries) == 1 {
		bal, err := ReadERC20Balance(ctx, rpc, queries[0].Token, queries[0].Owner)
		if err != nil {
			return nil, err
		}
		return []*big.Int{bal}, nil
	}

	out := make([]*big.Int, len(queries))
	for start := 0; start < len(queries); start += maxMulticall3BatchSize {
		end := start + maxMulticall3BatchSize
		if end > len(queries) {
			end = len(queries)
		}
		chunk := queries[start:end]
		chunkBalances, err := readERC20BalancesMulticallChunk(ctx, rpc, chunk)
		if err != nil {
			for i, q := range chunk {
				bal, singleErr := ReadERC20Balance(ctx, rpc, q.Token, q.Owner)
				if singleErr != nil {
					return nil, singleErr
				}
				out[start+i] = bal
			}
			continue
		}
		copy(out[start:end], chunkBalances)
	}
	return out, nil
}

// 【功能】执行单分片 Multicall3 余额聚合读取并对失败子项执行单笔回退补查
func readERC20BalancesMulticallChunk(ctx context.Context, rpc SweepRPC, chunk []ERC20BalanceQuery) ([]*big.Int, error) {
	callData, err := EncodeMulticall3BalanceBatch(chunk)
	if err != nil {
		return nil, err
	}
	target := Multicall3Address
	raw, err := rpc.CallContract(ctx, ethereum.CallMsg{
		To:   &target,
		Data: callData,
	}, nil)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, errors.New("multicall3 returned empty response")
	}
	unpacked, err := multicall3ABI.Unpack("aggregate3", raw)
	if err != nil || len(unpacked) != 1 {
		return nil, errors.New("multicall3 unpack failed")
	}
	var results []multicall3Result
	converted := abi.ConvertType(unpacked[0], &results)
	resPtr, ok := converted.(*[]multicall3Result)
	if !ok || resPtr == nil || len(*resPtr) != len(chunk) {
		return nil, errors.New("multicall3 result count mismatch")
	}
	decoded := *resPtr
	balances := make([]*big.Int, len(chunk))
	for i, item := range decoded {
		if item.Success && len(item.ReturnData) >= 32 {
			balances[i] = new(big.Int).SetBytes(item.ReturnData)
			continue
		}
		bal, singleErr := ReadERC20Balance(ctx, rpc, chunk[i].Token, chunk[i].Owner)
		if singleErr != nil {
			return nil, singleErr
		}
		balances[i] = bal
	}
	return balances, nil
}

// 【功能】按需检测子地址原生 Gas 是否充足：足够则直接归集，不足则由热钱包精准补差额后再归集
func ExecuteOnDemandSweep(
	ctx context.Context,
	rpc SweepRPC,
	hotGasKey *ecdsa.PrivateKey,
	childKey *ecdsa.PrivateKey,
	req SweepRequest,
) (SweepResult, error) {
	if rpc == nil || childKey == nil || req.ChainID <= 0 || req.TokenAddress == (common.Address{}) ||
		req.ChildAddress == (common.Address{}) || req.TreasuryAddress == (common.Address{}) ||
		req.AmountAtomic == nil || req.AmountAtomic.Sign() <= 0 {
		return SweepResult{}, ErrInvalidSweepRequest
	}
	derivedChild := crypto.PubkeyToAddress(childKey.PublicKey)
	if derivedChild != req.ChildAddress {
		return SweepResult{}, fmt.Errorf("%w: child key mismatch", ErrInvalidSweepRequest)
	}
	maxTopups := req.MaxGasTopups
	if maxTopups <= 0 {
		maxTopups = DefaultMaxGasTopupAttempts
	}

	calldata := EncodeERC20Transfer(req.TreasuryAddress, req.AmountAtomic)
	gasPrice, err := rpc.SuggestGasPrice(ctx)
	if err != nil {
		return SweepResult{}, fmt.Errorf("suggest gas price: %w", err)
	}
	if gasPrice == nil || gasPrice.Sign() <= 0 {
		gasPrice = big.NewInt(1_000_000_000)
	}
	bufferedGasPrice := new(big.Int).Div(new(big.Int).Mul(gasPrice, big.NewInt(DefaultGasBufferPercent)), big.NewInt(100))
	if bufferedGasPrice.Sign() <= 0 {
		bufferedGasPrice = gasPrice
	}

	gasLimit, estErr := rpc.EstimateGas(ctx, ethereum.CallMsg{
		From: req.ChildAddress,
		To:   &req.TokenAddress,
		Data: calldata,
	})
	if estErr != nil || gasLimit < 45000 {
		gasLimit = defaultERC20TransferGas
		if req.ChainID == 42161 && gasLimit < 600000 {
			gasLimit = 600000
		}
	} else {
		gasLimit = gasLimit * DefaultGasBufferPercent / 100
	}

	neededWei := new(big.Int).Mul(new(big.Int).SetUint64(gasLimit), bufferedGasPrice)
	if l1Fee := EstimateOPStackL1Fee(ctx, rpc, req.ChainID, req.TokenAddress, calldata, gasLimit, bufferedGasPrice); l1Fee.Sign() > 0 {
		neededWei.Add(neededWei, l1Fee)
	}
	childNativeBal, err := rpc.BalanceAt(ctx, req.ChildAddress, nil)
	if err != nil {
		return SweepResult{}, fmt.Errorf("read child native balance: %w", err)
	}

	if childNativeBal.Cmp(neededWei) < 0 {
		deficit := new(big.Int).Sub(neededWei, childNativeBal)
		return sendGasTopup(ctx, rpc, hotGasKey, req.ChainID, req.ChildAddress, childNativeBal, deficit, bufferedGasPrice, req.GasTopupCount, maxTopups)
	}

	nonce, err := rpc.PendingNonceAt(ctx, req.ChildAddress)
	if err != nil {
		return SweepResult{}, fmt.Errorf("read child nonce: %w", err)
	}
	tx := types.NewTransaction(nonce, req.TokenAddress, big.NewInt(0), gasLimit, bufferedGasPrice, calldata)
	signer := types.LatestSignerForChainID(big.NewInt(req.ChainID))
	signedTx, err := types.SignTx(tx, signer, childKey)
	if err != nil {
		return SweepResult{}, fmt.Errorf("sign sweep tx: %w", err)
	}
	if err := rpc.SendTransaction(ctx, signedTx); err != nil {
		if isInsufficientGasFundsError(err) {
			freshBal, balErr := rpc.BalanceAt(ctx, req.ChildAddress, nil)
			if balErr != nil {
				freshBal = childNativeBal
			}
			extraNeeded := new(big.Int).Mul(neededWei, big.NewInt(125))
			extraNeeded.Div(extraNeeded, big.NewInt(100))
			deficit := new(big.Int).Sub(extraNeeded, freshBal)
			if deficit.Sign() <= 0 {
				deficit = new(big.Int).Div(neededWei, big.NewInt(4))
			}
			return sendGasTopup(ctx, rpc, hotGasKey, req.ChainID, req.ChildAddress, freshBal, deficit, bufferedGasPrice, req.GasTopupCount, maxTopups)
		}
		return SweepResult{}, fmt.Errorf("broadcast sweep tx: %w", err)
	}
	return SweepResult{
		Action:      "swept",
		SweepTxHash: signedTx.Hash(),
	}, nil
}

// 【功能】由热钱包向子收款地址精准补充差额原生 Gas，内置余额与重试上限保护
func sendGasTopup(
	ctx context.Context,
	rpc SweepRPC,
	hotGasKey *ecdsa.PrivateKey,
	chainID int64,
	childAddress common.Address,
	childCurrentBal *big.Int,
	deficitWei *big.Int,
	gasPrice *big.Int,
	attempts int,
	maxAttempts int,
) (SweepResult, error) {
	if attempts >= maxAttempts {
		return SweepResult{}, ErrGasTopupLimitExceeded
	}
	if hotGasKey == nil {
		return SweepResult{}, errors.New("hdwallet: hot gas wallet signer is not configured")
	}
	hotAddr := crypto.PubkeyToAddress(hotGasKey.PublicKey)
	if hotAddr == childAddress {
		childSnap := big.NewInt(0)
		if childCurrentBal != nil && childCurrentBal.Sign() > 0 {
			childSnap = new(big.Int).Set(childCurrentBal)
		}
		return SweepResult{}, &InsufficientHotGasError{
			ChainID:    chainID,
			ChildHas:   childSnap,
			DeficitWei: new(big.Int).Set(deficitWei),
			HotBalance: new(big.Int).Set(childSnap),
			NeededHot:  new(big.Int).Add(childSnap, deficitWei),
		}
	}
	hotBal, err := rpc.BalanceAt(ctx, hotAddr, nil)
	if err != nil {
		return SweepResult{}, fmt.Errorf("read hot gas wallet balance: %w", err)
	}
	topupGasLimit := estimateNativeTransferGasLimit(ctx, rpc, chainID, hotAddr, childAddress, deficitWei)
	topupFee := new(big.Int).Mul(new(big.Int).SetUint64(topupGasLimit), gasPrice)
	actualTopupWei := new(big.Int).Set(deficitWei)
	if chainID != 1 {
		childBase := big.NewInt(0)
		if childCurrentBal != nil && childCurrentBal.Sign() > 0 {
			childBase = childCurrentBal
		}
		neededNow := new(big.Int).Add(childBase, deficitWei)
		comfortTarget := new(big.Int).Mul(neededNow, big.NewInt(2))
		spikeFloor := antiSpikeChildTargetWei(chainID)
		if comfortTarget.Cmp(spikeFloor) < 0 {
			comfortTarget = spikeFloor
		}
		if comfortTarget.Cmp(childBase) > 0 {
			bufferedDeficit := new(big.Int).Sub(comfortTarget, childBase)
			if bufferedDeficit.Cmp(actualTopupWei) > 0 {
				bufferedHotReq := new(big.Int).Add(bufferedDeficit, topupFee)
				if hotBal.Cmp(bufferedHotReq) >= 0 {
					actualTopupWei = bufferedDeficit
				}
			}
		}
	}
	totalHotRequired := new(big.Int).Add(actualTopupWei, topupFee)
	if hotBal.Cmp(totalHotRequired) < 0 {
		childSnap := big.NewInt(0)
		if childCurrentBal != nil && childCurrentBal.Sign() > 0 {
			childSnap = new(big.Int).Set(childCurrentBal)
		}
		return SweepResult{}, &InsufficientHotGasError{
			ChainID:    chainID,
			ChildHas:   childSnap,
			DeficitWei: new(big.Int).Set(deficitWei),
			HotBalance: new(big.Int).Set(hotBal),
			NeededHot:  new(big.Int).Set(new(big.Int).Add(deficitWei, topupFee)),
		}
	}
	hotNonce, err := rpc.PendingNonceAt(ctx, hotAddr)
	if err != nil {
		return SweepResult{}, fmt.Errorf("read hot gas wallet nonce: %w", err)
	}
	topupTx := types.NewTransaction(hotNonce, childAddress, actualTopupWei, topupGasLimit, gasPrice, nil)
	signer := types.LatestSignerForChainID(big.NewInt(chainID))
	signedTopup, err := types.SignTx(topupTx, signer, hotGasKey)
	if err != nil {
		return SweepResult{}, fmt.Errorf("sign gas topup tx: %w", err)
	}
	if err := rpc.SendTransaction(ctx, signedTopup); err != nil {
		return SweepResult{}, fmt.Errorf("broadcast gas topup tx: %w", err)
	}
	return SweepResult{
		Action:         "gas_topup",
		GasTopupTxHash: signedTopup.Hash(),
		GasTopupWei:    new(big.Int).Set(actualTopupWei),
	}, nil
}

// 【功能】动态估算原生 Gas 转账所需 GasLimit，避免 Arbitrum 等把 L1 数据费计入 gasLimit 的链报 intrinsic gas too low
func estimateNativeTransferGasLimit(
	ctx context.Context,
	rpc SweepRPC,
	chainID int64,
	from common.Address,
	to common.Address,
	value *big.Int,
) uint64 {
	gasLimit := nativeTransferGasLimit
	estVal := big.NewInt(1)
	if value != nil && value.Sign() > 0 {
		estVal = value
	}
	if est, err := rpc.EstimateGas(ctx, ethereum.CallMsg{
		From:  from,
		To:    &to,
		Value: estVal,
	}); err == nil && est > gasLimit {
		gasLimit = est * 150 / 100
	}
	if chainID == 42161 && gasLimit < arbitrumNativeTransferGasFloor {
		gasLimit = arbitrumNativeTransferGasFloor
	}
	return gasLimit
}

// 【功能】返回低 Gas 链子钱包补气时的抗瞬时 Gas 飙升目标余额底线（避免连补多次小差额撞上重试上限）
func antiSpikeChildTargetWei(chainID int64) *big.Int {
	switch chainID {
	case 8453, 10:
		return big.NewInt(60_000_000_000_000)
	case 56, 59144:
		return big.NewInt(60_000_000_000_000)
	case 42161:
		return big.NewInt(100_000_000_000_000)
	case 137:
		return new(big.Int).Mul(big.NewInt(40_000_000), big.NewInt(1_000_000_000))
	case 43114:
		return big.NewInt(6_000_000_000_000_000)
	default:
		return big.NewInt(0)
	}
}

// 【功能】在 Base / OP Mainnet 等 OP Stack 二层链上查询 GasPriceOracle 预编译合约估算 L1 数据费并附加安全缓冲
func EstimateOPStackL1Fee(
	ctx context.Context,
	rpc SweepRPC,
	chainID int64,
	to common.Address,
	txData []byte,
	gasLimit uint64,
	gasPrice *big.Int,
) *big.Int {
	if chainID != 8453 && chainID != 10 {
		return big.NewInt(0)
	}
	floor := big.NewInt(minOPStackL1ReserveWei)
	sampleTx := types.NewTransaction(0, to, big.NewInt(0), gasLimit, gasPrice, txData)
	rawTx, err := sampleTx.MarshalBinary()
	if err != nil || len(rawTx) == 0 {
		return floor
	}
	paddedLen := ((len(rawTx) + 31) / 32) * 32
	abiCall := make([]byte, 4+32+32+paddedLen)
	copy(abiCall[0:4], opStackGetL1FeeSelect)
	big.NewInt(32).FillBytes(abiCall[4:36])
	big.NewInt(int64(len(rawTx))).FillBytes(abiCall[36:68])
	copy(abiCall[68:], rawTx)

	oracle := opStackGasOracleAddr
	out, callErr := rpc.CallContract(ctx, ethereum.CallMsg{
		To:   &oracle,
		Data: abiCall,
	}, nil)
	if callErr != nil || len(out) == 0 {
		return floor
	}
	l1Fee := new(big.Int).SetBytes(out)
	buffered := new(big.Int).Div(new(big.Int).Mul(l1Fee, big.NewInt(150)), big.NewInt(100))
	if buffered.Cmp(floor) < 0 {
		return floor
	}
	return buffered
}

// 【功能】识别节点返回的 Gas 原生余额不足错误，用于触发二次精准补 Gas
func isInsufficientGasFundsError(err error) bool {
	if err == nil {
		return false
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "insufficient funds for gas") ||
		strings.Contains(lower, "insufficient funds for intrinsic transaction cost")
}
