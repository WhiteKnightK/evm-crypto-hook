package gateway

import (
	"math/big"
	"os"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/shopspring/decimal"
)

type TokenSpec struct {
	Symbol   string `json:"symbol"`
	Address  string `json:"address"`
	Decimals int    `json:"decimals"`
}

type ChainSpec struct {
	ChainID               int64       `json:"chain_id"`
	ID                    string      `json:"id"`
	Name                  string      `json:"name"`
	NativeSymbol          string      `json:"native_symbol"`
	DefaultRPC            string      `json:"-"`
	RPCEnvKey             string      `json:"-"`
	RequiredConfirmations uint64      `json:"required_confirmations"`
	ExplorerTxURL         string      `json:"explorer_tx_url"`
	Tokens                []TokenSpec `json:"tokens"`
}

var BuiltinChains = []ChainSpec{
	{
		ChainID:               56,
		ID:                    "bsc",
		Name:                  "BNB Smart Chain (BEP20)",
		NativeSymbol:          "BNB",
		DefaultRPC:            "https://bsc-rpc.publicnode.com",
		RPCEnvKey:             "RPC_URL_BSC",
		RequiredConfirmations: 6,
		ExplorerTxURL:         "https://bscscan.com/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDT", Address: "0x55d398326f99059fF775485246999027B3197955", Decimals: 18},
			{Symbol: "USDC", Address: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d", Decimals: 18},
		},
	},
	{
		ChainID:               42161,
		ID:                    "arbitrum",
		Name:                  "Arbitrum One",
		NativeSymbol:          "ETH",
		DefaultRPC:            "https://arbitrum-one-rpc.publicnode.com",
		RPCEnvKey:             "RPC_URL_ARBITRUM",
		RequiredConfirmations: 8,
		ExplorerTxURL:         "https://arbiscan.io/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDT", Address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", Decimals: 6},
			{Symbol: "USDC", Address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", Decimals: 6},
		},
	},
	{
		ChainID:               8453,
		ID:                    "base",
		Name:                  "Base",
		NativeSymbol:          "ETH",
		DefaultRPC:            "https://base-rpc.publicnode.com",
		RPCEnvKey:             "RPC_URL_BASE",
		RequiredConfirmations: 6,
		ExplorerTxURL:         "https://basescan.org/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDC", Address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", Decimals: 6},
			{Symbol: "USDT", Address: "0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2", Decimals: 6},
		},
	},
	{
		ChainID:               137,
		ID:                    "polygon",
		Name:                  "Polygon PoS",
		NativeSymbol:          "POL",
		DefaultRPC:            "https://polygon-bor-rpc.publicnode.com",
		RPCEnvKey:             "RPC_URL_POLYGON",
		RequiredConfirmations: 12,
		ExplorerTxURL:         "https://polygonscan.com/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDT", Address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", Decimals: 6},
			{Symbol: "USDC", Address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", Decimals: 6},
		},
	},
	{
		ChainID:               10,
		ID:                    "optimism",
		Name:                  "OP Mainnet",
		NativeSymbol:          "ETH",
		DefaultRPC:            "https://optimism-rpc.publicnode.com",
		RPCEnvKey:             "RPC_URL_OPTIMISM",
		RequiredConfirmations: 6,
		ExplorerTxURL:         "https://optimistic.etherscan.io/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDT", Address: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", Decimals: 6},
			{Symbol: "USDC", Address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", Decimals: 6},
		},
	},
	{
		ChainID:               1,
		ID:                    "ethereum",
		Name:                  "Ethereum Mainnet",
		NativeSymbol:          "ETH",
		DefaultRPC:            "https://ethereum-rpc.publicnode.com",
		RPCEnvKey:             "RPC_URL_ETHEREUM",
		RequiredConfirmations: 3,
		ExplorerTxURL:         "https://etherscan.io/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDT", Address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", Decimals: 6},
			{Symbol: "USDC", Address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", Decimals: 6},
		},
	},
	{
		ChainID:               43114,
		ID:                    "avalanche",
		Name:                  "Avalanche C-Chain",
		NativeSymbol:          "AVAX",
		DefaultRPC:            "https://avalanche-c-chain-rpc.publicnode.com",
		RPCEnvKey:             "RPC_URL_AVALANCHE",
		RequiredConfirmations: 6,
		ExplorerTxURL:         "https://snowtrace.io/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDT", Address: "0x9702230A8Ea53601f5cD2dc00fDBc13d4dF4A8c7", Decimals: 6},
			{Symbol: "USDC", Address: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E", Decimals: 6},
		},
	},
	{
		ChainID:               59144,
		ID:                    "linea",
		Name:                  "Linea",
		NativeSymbol:          "ETH",
		DefaultRPC:            "https://rpc.linea.build",
		RPCEnvKey:             "RPC_URL_LINEA",
		RequiredConfirmations: 6,
		ExplorerTxURL:         "https://lineascan.build/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDC", Address: "0x176211869cA2b568f2A7D4EE941E073a821EE1ff", Decimals: 6},
			{Symbol: "USDT", Address: "0xA219439258ca9da29E9Cc4cE5596924745e12B93", Decimals: 6},
		},
	},
}

// 【功能】解析当前启用的 EVM 网络与官方稳定币合约配置列表
func ResolveActiveChains(enabledCSV string) []ChainSpec {
	raw := strings.TrimSpace(enabledCSV)
	if raw == "" {
		raw = "bsc,arbitrum,base,polygon"
	}
	allowAll := strings.EqualFold(raw, "all") || raw == "*"
	allowed := make(map[string]struct{})
	for _, item := range strings.Split(raw, ",") {
		k := strings.ToLower(strings.TrimSpace(item))
		if k != "" {
			allowed[k] = struct{}{}
		}
	}

	var out []ChainSpec
	for _, c := range BuiltinChains {
		if !allowAll {
			if _, ok := allowed[c.ID]; !ok {
				continue
			}
		}
		cloned := c
		cloned.Tokens = make([]TokenSpec, len(c.Tokens))
		for i, t := range c.Tokens {
			cloned.Tokens[i] = TokenSpec{
				Symbol:   t.Symbol,
				Address:  common.HexToAddress(t.Address).Hex(),
				Decimals: t.Decimals,
			}
		}
		out = append(out, cloned)
	}
	return out
}

// 【功能】读取指定链的生效 RPC 地址（环境变量优先，回退公共 HTTPS 节点）
func ResolveChainRPC(c ChainSpec) string {
	if custom := strings.TrimSpace(os.Getenv(c.RPCEnvKey)); custom != "" {
		return custom
	}
	return c.DefaultRPC
}

// 【功能】将链上 ERC-20 最小单位整数转换为标准美元十进制金额
func AtomicToUSD(amount *big.Int, decimals int) decimal.Decimal {
	if amount == nil || amount.Sign() <= 0 {
		return decimal.Zero
	}
	return decimal.NewFromBigInt(amount, int32(-decimals))
}
