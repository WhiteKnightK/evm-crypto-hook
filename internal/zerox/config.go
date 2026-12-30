package zerox

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/shopspring/decimal"
)

var ErrUnavailable = errors.New("0x cross-chain recharge is disabled")

type Config struct {
	APIKey         string
	BaseURL        string
	MinimumUSD     decimal.Decimal
	MaxSubsidyBPS  int64
	MaxSubsidyUSD  decimal.Decimal
	RequestTimeout time.Duration
}

func LoadConfigFromEnv() (Config, error) {
	apiKey := strings.TrimSpace(os.Getenv("ZEROX_API_KEY"))
	if apiKey == "" {
		return Config{}, ErrUnavailable
	}
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("ZEROX_API_BASE_URL")), "/")
	if baseURL == "" {
		baseURL = "https://api.0x.org"
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil {
		return Config{}, fmt.Errorf("invalid ZEROX_API_BASE_URL")
	}
	minimum, err := decimal.NewFromString(envOr("CRYPTO_RECHARGE_CROSS_CHAIN_MIN_USD", "10"))
	if err != nil || minimum.LessThan(decimal.New(1, -2)) || minimum.GreaterThan(decimal.NewFromInt(100_000)) || !minimum.Equal(minimum.Truncate(2)) {
		return Config{}, fmt.Errorf("invalid CRYPTO_RECHARGE_CROSS_CHAIN_MIN_USD")
	}
	maxSubsidy, err := decimal.NewFromString(envOr("CRYPTO_RECHARGE_MAX_SUBSIDY_USD", "0.50"))
	// The USD cap and the per-payment BPS budget are configured independently.
	// Keep existing $500 cap configurations valid when changing the BPS budget.
	if err != nil || maxSubsidy.IsNegative() || maxSubsidy.GreaterThan(decimal.NewFromInt(500)) || !maxSubsidy.Equal(maxSubsidy.Truncate(6)) {
		return Config{}, fmt.Errorf("invalid CRYPTO_RECHARGE_MAX_SUBSIDY_USD")
	}
	bpsDecimal, err := decimal.NewFromString(envOr("CRYPTO_RECHARGE_MAX_SUBSIDY_BPS", "100"))
	if err != nil || !bpsDecimal.Equal(bpsDecimal.Truncate(0)) || bpsDecimal.IsNegative() || bpsDecimal.GreaterThan(decimal.NewFromInt(5_000)) {
		return Config{}, fmt.Errorf("invalid CRYPTO_RECHARGE_MAX_SUBSIDY_BPS")
	}
	return Config{
		APIKey: apiKey, BaseURL: baseURL, MinimumUSD: minimum,
		MaxSubsidyBPS: bpsDecimal.IntPart(), MaxSubsidyUSD: maxSubsidy,
		RequestTimeout: 15 * time.Second,
	}, nil
}

func (config Config) MinimumSettlement(credit decimal.Decimal) decimal.Decimal {
	percentage := credit.Mul(decimal.NewFromInt(config.MaxSubsidyBPS)).Div(decimal.NewFromInt(10_000))
	allowed := percentage
	if config.MaxSubsidyUSD.LessThan(allowed) {
		allowed = config.MaxSubsidyUSD
	}
	return credit.Sub(allowed)
}

func envOr(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}
