package hdwallet

import (
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

// 【功能】使用 BIP-32 官方测试向量验证主密钥与多级子密钥派生及 xpub/xprv 序列化
func TestBIP32OfficialTestVector1(t *testing.T) {
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	require.NoError(t, err)

	master, err := NewMaster(seed)
	require.NoError(t, err)
	require.Equal(t, "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi", master.String())

	masterPub, err := master.Neuter()
	require.NoError(t, err)
	require.Equal(t, "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8", masterPub.String())

	m0h, err := master.DerivePath("m/0'")
	require.NoError(t, err)
	require.Equal(t, "xprv9uHRZZhk6KAJC1avXpDAp4MDc3sQKNxDiPvvkX8Br5ngLNv1TxvUxt4cV1rGL5hj6KCesnDYUhd7oWgT11eZG7XnxHrnYeSvkzY7d2bhkJ7", m0h.String())

	m0hPub, err := m0h.Neuter()
	require.NoError(t, err)
	require.Equal(t, "xpub68Gmy5EdvgibQVfPdqkBBCHxA5htiqg55crXYuXoQRKfDBFA1WEjWgP6LHhwBZeNK1VTsfTFUHCdrfp1bgwQ9xv5ski8PX9rL2dZXvgGDnw", m0hPub.String())

	m0h1Priv, err := master.DerivePath("m/0'/1")
	require.NoError(t, err)
	require.Equal(t, "xprv9wTYmMFdV23N2TdNG573QoEsfRrWKQgWeibmLntzniatZvR9BmLnvSxqu53Kw1UmYPxLgboyZQaXwTCg8MSY3H2EU4pWcQDnRnrVA1xe8fs", m0h1Priv.String())

	m0h1FromPub, err := m0hPub.DeriveChild(1)
	require.NoError(t, err)
	m0h1PubFromPriv, err := m0h1Priv.Neuter()
	require.NoError(t, err)
	require.Equal(t, m0h1PubFromPriv.String(), m0h1FromPub.String())
}

// 【功能】验证 xpub 公钥派生出的 EVM 地址与 xprv 私钥派生出的地址完全一致且 xpub 无法导出私钥
func TestXPubAndXPrvDeriveIdenticalEVMAddresses(t *testing.T) {
	seed, err := hex.DecodeString("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	require.NoError(t, err)

	keystoreBytes, xpubStr, err := EncryptSeedKeystore(seed, "super-secret-passphrase", DefaultAccountPath)
	require.NoError(t, err)

	pubAccount, err := ParseExtendedKey(xpubStr)
	require.NoError(t, err)
	require.False(t, pubAccount.IsPrivate())

	_, err = pubAccount.DeriveChild(HardenedKeyStart)
	require.ErrorIs(t, err, ErrHardenedFromPublic)
	_, err = pubAccount.ECDSAPrivateKey()
	require.ErrorIs(t, err, ErrNotPrivateKey)

	privAccount, decryptedXPub, err := DecryptAccountPrivateKey(keystoreBytes, "super-secret-passphrase")
	require.NoError(t, err)
	defer privAccount.Zero()
	require.Equal(t, xpubStr, decryptedXPub)

	_, _, err = DecryptAccountPrivateKey(keystoreBytes, "wrong-passphrase")
	require.Error(t, err)

	for i := uint32(0); i < 50; i++ {
		pubChild, err := pubAccount.DeriveChild(i)
		require.NoError(t, err)
		privChild, err := privAccount.DeriveChild(i)
		require.NoError(t, err)

		pubAddr, err := pubChild.Address()
		require.NoError(t, err)
		privAddr, err := privChild.Address()
		require.NoError(t, err)
		require.Equal(t, privAddr, pubAddr, "mismatch at index %d", i)

		ecdsaPriv, err := privChild.ECDSAPrivateKey()
		require.NoError(t, err)
		require.NotNil(t, ecdsaPriv)
		privChild.Zero()
	}
}
