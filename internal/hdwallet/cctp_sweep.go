package hdwallet

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

var (
	erc20ApproveSelector   = crypto.Keccak256([]byte("approve(address,uint256)"))[:4]
	erc20AllowanceSelector = crypto.Keccak256([]byte("allowance(address,address)"))[:4]
	maxUint256ApproveValue = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 256), big.NewInt(1))
)

const (
	defaultERC20ApproveGas = uint64(65000)
	defaultCCTPBurnGas     = uint64(220000)
)

// CCTPSweepRequest describes a cross-chain ERC-20 sweep via Circle CCTP V2 or 0x Cross-Chain.
type CCTPSweepRequest struct {
	ChainID          int64
	TokenAddress     common.Address
	ChildAddress     common.Address
	TokenMessenger   common.Address
	AllowanceSpender common.Address
	AmountAtomic     *big.Int
	BurnCalldata     []byte
	CCTPFeeWei       *big.Int
	MinBurnGas       uint64
	GasTopupCount    int
	MaxGasTopups     int
	UnlimitedApprove bool
}

// 【功能】构造标准 ERC-20 approve(address,uint256) 调用数据
func EncodeERC20Approve(spender common.Address, amount *big.Int) []byte {
	data := make([]byte, 4+32+32)
	copy(data[0:4], erc20ApproveSelector)
	copy(data[4+12:4+32], spender.Bytes())
	if amount != nil && amount.Sign() > 0 {
		amount.FillBytes(data[36:68])
	}
	return data
}

// 【功能】构造标准 ERC-20 allowance(address,address) 只读调用数据
func EncodeERC20Allowance(owner, spender common.Address) []byte {
	data := make([]byte, 4+32+32)
	copy(data[0:4], erc20AllowanceSelector)
	copy(data[4+12:4+32], owner.Bytes())
	copy(data[36+12:36+32], spender.Bytes())
	return data
}

// 【功能】查询子地址对指定合约的 ERC-20 当前授权额度
func ReadERC20Allowance(ctx context.Context, rpc SweepRPC, token, owner, spender common.Address) (*big.Int, error) {
	raw, err := rpc.CallContract(ctx, ethereum.CallMsg{
		To:   &token,
		Data: EncodeERC20Allowance(owner, spender),
	}, nil)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return big.NewInt(0), nil
	}
	return new(big.Int).SetBytes(raw), nil
}

// 【功能】执行非 Base 链 USDC 的按需补 Gas + ERC-20 Approve + Circle CCTP V2 跨链燃烧归集
func ExecuteOnDemandCCTPSweep(
	ctx context.Context,
	rpc SweepRPC,
	hotGasKey *ecdsa.PrivateKey,
	childKey *ecdsa.PrivateKey,
	req CCTPSweepRequest,
) (SweepResult, error) {
	if rpc == nil || childKey == nil || req.ChainID <= 0 || req.TokenAddress == (common.Address{}) ||
		req.ChildAddress == (common.Address{}) || req.TokenMessenger == (common.Address{}) ||
		req.AmountAtomic == nil || req.AmountAtomic.Sign() <= 0 || len(req.BurnCalldata) == 0 {
		return SweepResult{}, ErrInvalidSweepRequest
	}
	if crypto.PubkeyToAddress(childKey.PublicKey) != req.ChildAddress {
		return SweepResult{}, fmt.Errorf("%w: child key mismatch", ErrInvalidSweepRequest)
	}
	maxTopups := req.MaxGasTopups
	if maxTopups <= 0 {
		maxTopups = DefaultMaxGasTopupAttempts
	}
	cctpFee := big.NewInt(0)
	if req.CCTPFeeWei != nil && req.CCTPFeeWei.Sign() > 0 {
		cctpFee = new(big.Int).Set(req.CCTPFeeWei)
	}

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

	spender := req.AllowanceSpender
	if spender == (common.Address{}) {
		spender = req.TokenMessenger
	}
	allowance, err := ReadERC20Allowance(ctx, rpc, req.TokenAddress, req.ChildAddress, spender)
	if err != nil {
		return SweepResult{}, fmt.Errorf("read ERC-20 allowance: %w", err)
	}
	needsApprove := allowance.Cmp(req.AmountAtomic) < 0
	needsZeroApproveFirst := needsApprove && allowance.Sign() > 0

	approveGas := uint64(0)
	var approveCalldata []byte
	if needsApprove {
		approveTargetAmount := req.AmountAtomic
		if needsZeroApproveFirst {
			approveTargetAmount = big.NewInt(0)
		} else if req.UnlimitedApprove {
			approveTargetAmount = maxUint256ApproveValue
		}
		approveCalldata = EncodeERC20Approve(spender, approveTargetAmount)
		est, estErr := rpc.EstimateGas(ctx, ethereum.CallMsg{
			From: req.ChildAddress,
			To:   &req.TokenAddress,
			Data: approveCalldata,
		})
		if estErr != nil || est < 40000 {
			approveGas = defaultERC20ApproveGas
			if req.ChainID == 42161 && approveGas < 600000 {
				approveGas = 600000
			}
		} else {
			approveGas = est * DefaultGasBufferPercent / 100
		}
	}

	burnGas := defaultCCTPBurnGas
	if req.ChainID == 42161 && burnGas < 1_200_000 {
		burnGas = 1_200_000
	}
	if req.MinBurnGas > burnGas {
		burnGas = req.MinBurnGas
	}
	if !needsApprove {
		est, estErr := rpc.EstimateGas(ctx, ethereum.CallMsg{
			From:  req.ChildAddress,
			To:    &req.TokenMessenger,
			Value: cctpFee,
			Data:  req.BurnCalldata,
		})
		if estErr == nil && est >= 80000 {
			estimatedBuffered := est * DefaultGasBufferPercent / 100
			if estimatedBuffered > burnGas {
				burnGas = estimatedBuffered
			}
		}
	}

	totalGasUnits := approveGas + burnGas
	if needsZeroApproveFirst {
		totalGasUnits += approveGas
	}
	totalNeededWei := new(big.Int).Mul(new(big.Int).SetUint64(totalGasUnits), bufferedGasPrice)
	totalNeededWei.Add(totalNeededWei, cctpFee)
	if l1Fee := EstimateOPStackL1Fee(ctx, rpc, req.ChainID, req.TokenMessenger, req.BurnCalldata, burnGas, bufferedGasPrice); l1Fee.Sign() > 0 {
		if needsApprove {
			l1Fee = new(big.Int).Mul(l1Fee, big.NewInt(2))
		}
		totalNeededWei.Add(totalNeededWei, l1Fee)
	}

	childNativeBal, err := rpc.BalanceAt(ctx, req.ChildAddress, nil)
	if err != nil {
		return SweepResult{}, fmt.Errorf("read child native balance: %w", err)
	}
	if childNativeBal.Cmp(totalNeededWei) < 0 {
		deficit := new(big.Int).Sub(totalNeededWei, childNativeBal)
		return sendGasTopup(ctx, rpc, hotGasKey, req.ChainID, req.ChildAddress, childNativeBal, deficit, bufferedGasPrice, req.GasTopupCount, maxTopups)
	}

	nonce, err := rpc.PendingNonceAt(ctx, req.ChildAddress)
	if err != nil {
		return SweepResult{}, fmt.Errorf("read child nonce: %w", err)
	}
	signer := types.LatestSignerForChainID(big.NewInt(req.ChainID))

	if needsApprove {
		tx := types.NewTransaction(nonce, req.TokenAddress, big.NewInt(0), approveGas, bufferedGasPrice, approveCalldata)
		signed, err := types.SignTx(tx, signer, childKey)
		if err != nil {
			return SweepResult{}, fmt.Errorf("sign CCTP approve tx: %w", err)
		}
		if err := rpc.SendTransaction(ctx, signed); err != nil {
			if isInsufficientGasFundsError(err) {
				deficit := new(big.Int).Div(totalNeededWei, big.NewInt(4))
				if deficit.Sign() <= 0 {
					deficit = big.NewInt(1)
				}
				return sendGasTopup(ctx, rpc, hotGasKey, req.ChainID, req.ChildAddress, childNativeBal, deficit, bufferedGasPrice, req.GasTopupCount, maxTopups)
			}
			return SweepResult{}, fmt.Errorf("broadcast CCTP approve tx: %w", err)
		}
		return SweepResult{
			Action:      "cctp_approve",
			SweepTxHash: signed.Hash(),
		}, nil
	}

	tx := types.NewTransaction(nonce, req.TokenMessenger, cctpFee, burnGas, bufferedGasPrice, req.BurnCalldata)
	signed, err := types.SignTx(tx, signer, childKey)
	if err != nil {
		return SweepResult{}, fmt.Errorf("sign CCTP burn tx: %w", err)
	}
	if err := rpc.SendTransaction(ctx, signed); err != nil {
		if isInsufficientGasFundsError(err) {
			deficit := new(big.Int).Div(totalNeededWei, big.NewInt(4))
			if deficit.Sign() <= 0 {
				deficit = big.NewInt(1)
			}
			return sendGasTopup(ctx, rpc, hotGasKey, req.ChainID, req.ChildAddress, childNativeBal, deficit, bufferedGasPrice, req.GasTopupCount, maxTopups)
		}
		return SweepResult{}, fmt.Errorf("broadcast CCTP burn tx: %w", err)
	}
	return SweepResult{
		Action:      "cctp_burn",
		SweepTxHash: signed.Hash(),
	}, nil
}

// 【功能】校验输入参数是否为合法的十六进制字节串
func DecodeCalldataHex(hexStr string) ([]byte, error) {
	cleaned := common.FromHex(hexStr)
	if len(cleaned) == 0 {
		return nil, errors.New("hdwallet: empty calldata hex")
	}
	return cleaned, nil
}
