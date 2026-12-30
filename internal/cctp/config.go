package cctp

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/shopspring/decimal"
)

var ErrUnavailable = errors.New("CCTP cross-chain recharge is disabled")

const (
	BaseDomain                    uint32 = 6
	MainnetTokenMessengerWithFees        = "0x71f54F818671cD0D7ea140Da213e5C8b5C92a408"
)

type Config struct {
	BaseURL        string
	MinimumUSD     decimal.Decimal
	RequestTimeout time.Duration
}

func LoadConfigFromEnv() (Config, error) {
	if !strings.EqualFold(strings.TrimSpace(os.Getenv("CCTP_ENABLED")), "true") {
		return Config{}, ErrUnavailable
	}
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("CCTP_API_BASE_URL")), "/")
	if baseURL == "" {
		baseURL = "https://iris-api.circle.com"
	}
	parsed, err := url.Parse(baseURL)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" || parsed.User != nil {
		return Config{}, fmt.Errorf("invalid CCTP_API_BASE_URL")
	}
	minimum, err := decimal.NewFromString(envOr("CRYPTO_RECHARGE_CROSS_CHAIN_MIN_USD", "10"))
	if err != nil || minimum.LessThan(decimal.New(1, -2)) || minimum.GreaterThan(decimal.NewFromInt(100_000)) || !minimum.Equal(minimum.Truncate(2)) {
		return Config{}, fmt.Errorf("invalid CRYPTO_RECHARGE_CROSS_CHAIN_MIN_USD")
	}
	return Config{BaseURL: baseURL, MinimumUSD: minimum, RequestTimeout: 15 * time.Second}, nil
}

func DomainForChain(chainID int64) (uint32, bool) {
	domain, ok := map[int64]uint32{
		1: 0, 43114: 1, 10: 2, 42161: 3, 8453: 6, 137: 7, 59144: 11,
	}[chainID]
	return domain, ok
}

func envOr(name, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(name)); value != "" {
		return value
	}
	return fallback
}
