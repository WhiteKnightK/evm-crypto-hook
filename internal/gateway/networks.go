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
	FallbackRPCs          []string    `json:"-"`
	RPCEnvKey             string      `json:"-"`
	RequiredConfirmations uint64      `json:"required_confirmations"`
	MinSweepUSD           string      `json:"min_sweep_usd"`
	ExplorerTxURL         string      `json:"explorer_tx_url"`
	Tokens                []TokenSpec `json:"tokens"`
}

const DefaultEnabledChainsCSV = "base,arbitrum,bsc,polygon,optimism,avalanche,linea,ethereum"

var BuiltinChains = []ChainSpec{
	{
		ChainID:               8453,
		ID:                    "base",
		Name:                  "Base",
		NativeSymbol:          "ETH",
		DefaultRPC:            "https://base-rpc.publicnode.com",
		FallbackRPCs:          []string{"https://mainnet.base.org", "https://1rpc.io/base"},
		RPCEnvKey:             "RPC_URL_BASE",
		RequiredConfirmations: 2,
		MinSweepUSD:           "0.50",
		ExplorerTxURL:         "https://basescan.org/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDC", Address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", Decimals: 6},
			{Symbol: "USDT", Address: "0xfde4C96c8593536E31F229EA8f37b2ADa2699bb2", Decimals: 6},
		},
	},
	{
		ChainID:               42161,
		ID:                    "arbitrum",
		Name:                  "Arbitrum One",
		NativeSymbol:          "ETH",
		DefaultRPC:            "https://arbitrum-one-rpc.publicnode.com",
		FallbackRPCs:          []string{"https://arb1.arbitrum.io/rpc", "https://1rpc.io/arb"},
		RPCEnvKey:             "RPC_URL_ARBITRUM",
		RequiredConfirmations: 4,
		MinSweepUSD:           "1.00",
		ExplorerTxURL:         "https://arbiscan.io/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDC", Address: "0xaf88d065e77c8cC2239327C5EDb3A432268e5831", Decimals: 6},
			{Symbol: "USDT", Address: "0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9", Decimals: 6},
		},
	},
	{
		ChainID:               56,
		ID:                    "bsc",
		Name:                  "BNB Smart Chain",
		NativeSymbol:          "BNB",
		DefaultRPC:            "https://bsc-rpc.publicnode.com",
		FallbackRPCs:          []string{"https://bsc-dataseed.bnbchain.org", "https://1rpc.io/bnb"},
		RPCEnvKey:             "RPC_URL_BSC",
		RequiredConfirmations: 3,
		MinSweepUSD:           "1.00",
		ExplorerTxURL:         "https://bscscan.com/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDT", Address: "0x55d398326f99059fF775485246999027B3197955", Decimals: 18},
			{Symbol: "USDC", Address: "0x8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d", Decimals: 18},
		},
	},
	{
		ChainID:               137,
		ID:                    "polygon",
		Name:                  "Polygon PoS",
		NativeSymbol:          "POL",
		DefaultRPC:            "https://polygon-bor-rpc.publicnode.com",
		FallbackRPCs:          []string{"https://polygon-rpc.com", "https://1rpc.io/matic"},
		RPCEnvKey:             "RPC_URL_POLYGON",
		RequiredConfirmations: 5,
		MinSweepUSD:           "1.00",
		ExplorerTxURL:         "https://polygonscan.com/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDC", Address: "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359", Decimals: 6},
			{Symbol: "USDT", Address: "0xc2132D05D31c914a87C6611C10748AEb04B58e8F", Decimals: 6},
		},
	},
	{
		ChainID:               10,
		ID:                    "optimism",
		Name:                  "OP Mainnet",
		NativeSymbol:          "ETH",
		DefaultRPC:            "https://optimism-rpc.publicnode.com",
		FallbackRPCs:          []string{"https://mainnet.optimism.io", "https://1rpc.io/op"},
		RPCEnvKey:             "RPC_URL_OPTIMISM",
		RequiredConfirmations: 2,
		MinSweepUSD:           "1.00",
		ExplorerTxURL:         "https://optimistic.etherscan.io/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDC", Address: "0x0b2C639c533813f4Aa9D7837CAf62653d097Ff85", Decimals: 6},
			{Symbol: "USDT", Address: "0x94b008aA00579c1307B0EF2c499aD98a8ce58e58", Decimals: 6},
		},
	},
	{
		ChainID:               43114,
		ID:                    "avalanche",
		Name:                  "Avalanche C-Chain",
		NativeSymbol:          "AVAX",
		DefaultRPC:            "https://avalanche-c-chain-rpc.publicnode.com",
		FallbackRPCs:          []string{"https://api.avax.network/ext/bc/C/rpc", "https://1rpc.io/avax/c"},
		RPCEnvKey:             "RPC_URL_AVALANCHE",
		RequiredConfirmations: 2,
		MinSweepUSD:           "1.00",
		ExplorerTxURL:         "https://snowtrace.io/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDC", Address: "0xB97EF9Ef8734C71904D8002F8b6Bc66Dd9c48a6E", Decimals: 6},
			{Symbol: "USDT", Address: "0x9702230A8Ea53601f5cD2dc00fDBc13d4dF4A8c7", Decimals: 6},
		},
	},
	{
		ChainID:               59144,
		ID:                    "linea",
		Name:                  "Linea",
		NativeSymbol:          "ETH",
		DefaultRPC:            "https://rpc.linea.build",
		FallbackRPCs:          []string{"https://linea-rpc.publicnode.com", "https://1rpc.io/linea"},
		RPCEnvKey:             "RPC_URL_LINEA",
		RequiredConfirmations: 2,
		MinSweepUSD:           "1.00",
		ExplorerTxURL:         "https://lineascan.build/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDC", Address: "0x176211869cA2b568f2A7D4EE941E073a821EE1ff", Decimals: 6},
			{Symbol: "USDT", Address: "0xA219439258ca9da29E9Cc4cE5596924745e12B93", Decimals: 6},
		},
	},
	{
		ChainID:               1,
		ID:                    "ethereum",
		Name:                  "Ethereum",
		NativeSymbol:          "ETH",
		DefaultRPC:            "https://ethereum-rpc.publicnode.com",
		FallbackRPCs:          []string{"https://ethereum.publicnode.com", "https://1rpc.io/eth"},
		RPCEnvKey:             "RPC_URL_ETHEREUM",
		RequiredConfirmations: 2,
		MinSweepUSD:           "2.00",
		ExplorerTxURL:         "https://etherscan.io/tx/",
		Tokens: []TokenSpec{
			{Symbol: "USDC", Address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", Decimals: 6},
			{Symbol: "USDT", Address: "0xdAC17F958D2ee523a2206206994597C13D831ec7", Decimals: 6},
		},
	},
}

// 【功能】解析当前启用的 EVM 网络与官方稳定币合约配置列表
func ResolveActiveChains(enabledCSV string) []ChainSpec {
	raw := strings.TrimSpace(enabledCSV)
	if raw == "" {
		raw = DefaultEnabledChainsCSV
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

// 【功能】按链 ID 查找内置链配置规格
func FindBuiltinChain(chainID int64) (ChainSpec, bool) {
	for _, c := range BuiltinChains {
		if c.ChainID == chainID {
			return c, true
		}
	}
	return ChainSpec{}, false
}

// 【功能】读取指定链的主 RPC 地址（环境变量优先，回退默认公共节点）
func ResolveChainRPC(c ChainSpec) string {
	if custom := strings.TrimSpace(os.Getenv(c.RPCEnvKey)); custom != "" {
		parts := strings.Split(custom, ",")
		if first := strings.TrimSpace(parts[0]); first != "" {
			return first
		}
	}
	return c.DefaultRPC
}

// 【功能】组装指定链用于只读余额与日志扫描的主备去重 RPC 节点列表
func ResolveChainReadRPCEndpoints(c ChainSpec) []string {
	seen := make(map[string]struct{})
	var out []string
	add := func(raw string) {
		trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
		if trimmed == "" {
			return
		}
		key := strings.ToLower(trimmed)
		if _, exists := seen[key]; exists {
			return
		}
		seen[key] = struct{}{}
		out = append(out, strings.TrimSpace(raw))
	}
	if custom := strings.TrimSpace(os.Getenv(c.RPCEnvKey)); custom != "" {
		for _, part := range strings.Split(custom, ",") {
			add(part)
		}
	}
	add(c.DefaultRPC)
	for _, fb := range c.FallbackRPCs {
		add(fb)
	}
	return out
}

// 【功能】将链上 ERC-20 最小单位整数转换为标准美元十进制金额
func AtomicToUSD(amount *big.Int, decimals int) decimal.Decimal {
	if amount == nil || amount.Sign() <= 0 {
		return decimal.Zero
	}
	return decimal.NewFromBigInt(amount, int32(-decimals))
}
