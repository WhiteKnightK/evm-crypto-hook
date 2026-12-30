package cctp

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestLoadConfigAllowsSmallCrossChainTestAmount(t *testing.T) {
	t.Setenv("CCTP_ENABLED", "true")
	t.Setenv("CRYPTO_RECHARGE_CROSS_CHAIN_MIN_USD", "0.1")

	config, err := LoadConfigFromEnv()
	require.NoError(t, err)
	require.Equal(t, "0.1", config.MinimumUSD.String())
}

func TestLoadConfigRejectsCrossChainMinimumBelowCheckoutFloor(t *testing.T) {
	t.Setenv("CCTP_ENABLED", "true")
	t.Setenv("CRYPTO_RECHARGE_CROSS_CHAIN_MIN_USD", "0.001")

	_, err := LoadConfigFromEnv()
	require.EqualError(t, err, "invalid CRYPTO_RECHARGE_CROSS_CHAIN_MIN_USD")
}
