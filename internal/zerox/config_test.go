package zerox

import (
	"testing"

	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"
)

func TestLoadConfigAllowsSmallCrossChainTestAmount(t *testing.T) {
	t.Setenv("ZEROX_API_KEY", "test-key")
	t.Setenv("CRYPTO_RECHARGE_CROSS_CHAIN_MIN_USD", "0.1")

	config, err := LoadConfigFromEnv()
	require.NoError(t, err)
	require.Equal(t, "0.1", config.MinimumUSD.String())
}

func TestLoadConfigRejectsCrossChainMinimumBelowCheckoutFloor(t *testing.T) {
	t.Setenv("ZEROX_API_KEY", "test-key")
	t.Setenv("CRYPTO_RECHARGE_CROSS_CHAIN_MIN_USD", "0.001")

	_, err := LoadConfigFromEnv()
	require.EqualError(t, err, "invalid CRYPTO_RECHARGE_CROSS_CHAIN_MIN_USD")
}

func TestLoadConfigAllowsHighSubsidyForSmallValueTesting(t *testing.T) {
	t.Setenv("ZEROX_API_KEY", "test-key")
	t.Setenv("CRYPTO_RECHARGE_MAX_SUBSIDY_BPS", "3000")

	config, err := LoadConfigFromEnv()
	require.NoError(t, err)
	require.Equal(t, int64(3000), config.MaxSubsidyBPS)
}

func TestLoadConfigRejectsSubsidyAboveSafetyCeiling(t *testing.T) {
	t.Setenv("ZEROX_API_KEY", "test-key")
	t.Setenv("CRYPTO_RECHARGE_MAX_SUBSIDY_BPS", "5001")

	_, err := LoadConfigFromEnv()
	require.EqualError(t, err, "invalid CRYPTO_RECHARGE_MAX_SUBSIDY_BPS")
}

func TestLoadConfigSubsidyUSDCeiling(t *testing.T) {
	t.Setenv("ZEROX_API_KEY", "test-key")
	for _, amount := range []string{"0", "100", "500"} {
		t.Run("allowed_"+amount, func(t *testing.T) {
			t.Setenv("CRYPTO_RECHARGE_MAX_SUBSIDY_USD", amount)
			config, err := LoadConfigFromEnv()
			require.NoError(t, err)
			require.Equal(t, amount, config.MaxSubsidyUSD.String())
		})
	}
	for _, amount := range []string{"-0.01", "500.000001", "501"} {
		t.Run("rejected_"+amount, func(t *testing.T) {
			t.Setenv("CRYPTO_RECHARGE_MAX_SUBSIDY_USD", amount)
			_, err := LoadConfigFromEnv()
			require.EqualError(t, err, "invalid CRYPTO_RECHARGE_MAX_SUBSIDY_USD")
		})
	}
}

func TestMinimumSettlementPreservesDefaultLimits(t *testing.T) {
	t.Setenv("ZEROX_API_KEY", "test-key")
	t.Setenv("CRYPTO_RECHARGE_MAX_SUBSIDY_BPS", "")
	t.Setenv("CRYPTO_RECHARGE_MAX_SUBSIDY_USD", "")
	config, err := LoadConfigFromEnv()
	require.NoError(t, err)
	require.Equal(t, int64(100), config.MaxSubsidyBPS)
	require.Equal(t, "0.5", config.MaxSubsidyUSD.String())
	for _, example := range []struct{ paid, minimum string }{
		{"10", "9.9"},
		{"100", "99.5"},
		{"10000", "9999.5"},
	} {
		require.Equal(t, example.minimum, config.MinimumSettlement(decimal.RequireFromString(example.paid)).String())
	}
}

func TestMinimumSettlementAllowsFivePercentAcrossSupportedRechargeAmounts(t *testing.T) {
	t.Setenv("ZEROX_API_KEY", "test-key")
	t.Setenv("CRYPTO_RECHARGE_MAX_SUBSIDY_BPS", "500")
	t.Setenv("CRYPTO_RECHARGE_MAX_SUBSIDY_USD", "500")
	config, err := LoadConfigFromEnv()
	require.NoError(t, err)
	for _, example := range []struct{ credit, discount, minimum string }{
		{"0.10", "0", "0.095"},
		{"1", "0", "0.95"},
		{"500", "20", "456"},
		{"500", "0", "475"},
		{"2500", "0", "2375"},
		{"10000", "0", "9500"},
	} {
		paid := decimal.RequireFromString(example.credit).Sub(decimal.RequireFromString(example.discount))
		require.Equal(t, example.minimum, config.MinimumSettlement(paid).String(), "credit %s discount %s", example.credit, example.discount)
	}
}

func TestMinimumSettlementAllowsTwoPointFivePercentAcrossSupportedRechargeAmounts(t *testing.T) {
	t.Setenv("ZEROX_API_KEY", "test-key")
	t.Setenv("CRYPTO_RECHARGE_MAX_SUBSIDY_BPS", "250")
	t.Setenv("CRYPTO_RECHARGE_MAX_SUBSIDY_USD", "250")
	config, err := LoadConfigFromEnv()
	require.NoError(t, err)
	for _, example := range []struct{ credit, discount, minimum string }{
		{"0.10", "0", "0.0975"},
		{"1", "0", "0.975"},
		{"500", "20", "468"},
		{"500", "0", "487.5"},
		{"2500", "0", "2437.5"},
		{"10000", "0", "9750"},
		{"10000", "850", "8921.25"},
	} {
		paid := decimal.RequireFromString(example.credit).Sub(decimal.RequireFromString(example.discount))
		require.Equal(t, example.minimum, config.MinimumSettlement(paid).String(), "credit %s discount %s", example.credit, example.discount)
	}
}
