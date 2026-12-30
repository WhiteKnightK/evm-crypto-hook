package hdwallet

import (
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/decred/dcrd/dcrec/secp256k1/v4"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

const (
	HardenedKeyStart uint32 = 0x80000000
)

var (
	xprvVersion = [4]byte{0x04, 0x88, 0xad, 0xe4}
	xpubVersion = [4]byte{0x04, 0x88, 0xb2, 0x1e}
	curveOrder  = crypto.S256().Params().N

	ErrInvalidSeed        = errors.New("hdwallet: seed must be between 16 and 64 bytes")
	ErrInvalidExtendedKey = errors.New("hdwallet: invalid extended key")
	ErrHardenedFromPublic = errors.New("hdwallet: cannot derive hardened child from public key")
	ErrNotPrivateKey      = errors.New("hdwallet: extended key does not contain private key")
	ErrInvalidPath        = errors.New("hdwallet: invalid derivation path")
)

type ExtendedKey struct {
	key         []byte
	chainCode   []byte
	depth       uint8
	parentFP    [4]byte
	childNumber uint32
	isPrivate   bool
}

// 【功能】根据 BIP-32 标准从随机种子派生主扩展私钥（master xprv）
func NewMaster(seed []byte) (*ExtendedKey, error) {
	if len(seed) < 16 || len(seed) > 64 {
		return nil, ErrInvalidSeed
	}
	mac := hmac.New(sha512.New, []byte("Bitcoin seed"))
	_, _ = mac.Write(seed)
	sum := mac.Sum(nil)
	il := sum[:32]
	ir := sum[32:]
	k := new(big.Int).SetBytes(il)
	if k.Sign() == 0 || k.Cmp(curveOrder) >= 0 {
		return nil, ErrInvalidSeed
	}
	return &ExtendedKey{
		key:       append([]byte(nil), il...),
		chainCode: append([]byte(nil), ir...),
		depth:     0,
		isPrivate: true,
	}, nil
}

// 【功能】返回扩展密钥是否包含私钥
func (k *ExtendedKey) IsPrivate() bool {
	return k != nil && k.isPrivate
}

// 【功能】从扩展私钥导出对应的扩展公钥（xpub），移除私钥材料供线上只读派生使用
func (k *ExtendedKey) Neuter() (*ExtendedKey, error) {
	if k == nil {
		return nil, ErrInvalidExtendedKey
	}
	if !k.isPrivate {
		return &ExtendedKey{
			key:         append([]byte(nil), k.key...),
			chainCode:   append([]byte(nil), k.chainCode...),
			depth:       k.depth,
			parentFP:    k.parentFP,
			childNumber: k.childNumber,
			isPrivate:   false,
		}, nil
	}
	pub, err := compressedPubKeyFromPriv(k.key)
	if err != nil {
		return nil, err
	}
	return &ExtendedKey{
		key:         pub,
		chainCode:   append([]byte(nil), k.chainCode...),
		depth:       k.depth,
		parentFP:    k.parentFP,
		childNumber: k.childNumber,
		isPrivate:   false,
	}, nil
}

// 【功能】按 BIP-32 规则派生单个子密钥（支持 xpub 公钥非硬化派生与 xprv 私钥派生）
func (k *ExtendedKey) DeriveChild(index uint32) (*ExtendedKey, error) {
	if k == nil {
		return nil, ErrInvalidExtendedKey
	}
	hardened := index >= HardenedKeyStart
	if hardened && !k.isPrivate {
		return nil, ErrHardenedFromPublic
	}

	var data [37]byte
	var parentPub []byte
	if k.isPrivate {
		var err error
		parentPub, err = compressedPubKeyFromPriv(k.key)
		if err != nil {
			return nil, err
		}
		if hardened {
			data[0] = 0x00
			copy(data[1:33], k.key)
		} else {
			copy(data[0:33], parentPub)
		}
	} else {
		parentPub = k.key
		copy(data[0:33], parentPub)
	}
	binary.BigEndian.PutUint32(data[33:37], index)

	mac := hmac.New(sha512.New, k.chainCode)
	_, _ = mac.Write(data[:])
	sum := mac.Sum(nil)
	il := sum[:32]
	ir := sum[32:]

	ilInt := new(big.Int).SetBytes(il)
	if ilInt.Cmp(curveOrder) >= 0 {
		return nil, ErrInvalidExtendedKey
	}

	fp := keyFingerprint(parentPub)
	if k.isPrivate {
		parentInt := new(big.Int).SetBytes(k.key)
		childInt := new(big.Int).Add(ilInt, parentInt)
		childInt.Mod(childInt, curveOrder)
		if childInt.Sign() == 0 {
			return nil, ErrInvalidExtendedKey
		}
		childBytes := make([]byte, 32)
		childInt.FillBytes(childBytes)
		return &ExtendedKey{
			key:         childBytes,
			chainCode:   append([]byte(nil), ir...),
			depth:       k.depth + 1,
			parentFP:    fp,
			childNumber: index,
			isPrivate:   true,
		}, nil
	}

	parentKey, err := secp256k1.ParsePubKey(k.key)
	if err != nil {
		return nil, ErrInvalidExtendedKey
	}
	ilKey := secp256k1.PrivKeyFromBytes(il).PubKey()
	var parentJac, ilJac, childJac secp256k1.JacobianPoint
	parentKey.AsJacobian(&parentJac)
	ilKey.AsJacobian(&ilJac)
	secp256k1.AddNonConst(&parentJac, &ilJac, &childJac)
	if childJac.X.IsZero() && childJac.Y.IsZero() {
		return nil, ErrInvalidExtendedKey
	}
	childJac.ToAffine()
	childPub := secp256k1.NewPublicKey(&childJac.X, &childJac.Y).SerializeCompressed()
	return &ExtendedKey{
		key:         childPub,
		chainCode:   append([]byte(nil), ir...),
		depth:       k.depth + 1,
		parentFP:    fp,
		childNumber: index,
		isPrivate:   false,
	}, nil
}

// 【功能】按 BIP-44 风格路径（如 m/44'/60'/0'/0）连续派生子密钥
func (k *ExtendedKey) DerivePath(path string) (*ExtendedKey, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || trimmed == "m" || trimmed == "M" {
		return k, nil
	}
	trimmed = strings.TrimPrefix(trimmed, "m/")
	trimmed = strings.TrimPrefix(trimmed, "M/")
	parts := strings.Split(trimmed, "/")
	cur := k
	for _, part := range parts {
		if part == "" {
			return nil, ErrInvalidPath
		}
		hardened := strings.HasSuffix(part, "'") || strings.HasSuffix(part, "h") || strings.HasSuffix(part, "H")
		numStr := strings.TrimRight(part, "'hH")
		val, err := strconv.ParseUint(numStr, 10, 32)
		if err != nil || val >= uint64(HardenedKeyStart) {
			return nil, fmt.Errorf("%w: %q", ErrInvalidPath, part)
		}
		idx := uint32(val)
		if hardened {
			idx += HardenedKeyStart
		}
		cur, err = cur.DeriveChild(idx)
		if err != nil {
			return nil, err
		}
	}
	return cur, nil
}

// 【功能】将扩展密钥转换为对应的以太坊 EVM 地址（公钥与私钥均适用）
func (k *ExtendedKey) Address() (common.Address, error) {
	if k == nil {
		return common.Address{}, ErrInvalidExtendedKey
	}
	if k.isPrivate {
		priv, err := crypto.ToECDSA(k.key)
		if err != nil {
			return common.Address{}, err
		}
		return crypto.PubkeyToAddress(priv.PublicKey), nil
	}
	pub, err := secp256k1.ParsePubKey(k.key)
	if err != nil {
		return common.Address{}, ErrInvalidExtendedKey
	}
	uncompressed := pub.SerializeUncompressed()
	ecdsaPub, err := crypto.UnmarshalPubkey(uncompressed)
	if err != nil {
		return common.Address{}, err
	}
	return crypto.PubkeyToAddress(*ecdsaPub), nil
}

// 【功能】提取扩展私钥对应的 ECDSA 私钥对象（仅私钥模式可用）
func (k *ExtendedKey) ECDSAPrivateKey() (*ecdsa.PrivateKey, error) {
	if k == nil || !k.isPrivate {
		return nil, ErrNotPrivateKey
	}
	return crypto.ToECDSA(k.key)
}

// 【功能】清空扩展密钥内存中的私钥字节以降低残留风险
func (k *ExtendedKey) Zero() {
	if k == nil {
		return
	}
	for i := range k.key {
		k.key[i] = 0
	}
	for i := range k.chainCode {
		k.chainCode[i] = 0
	}
}

// 【功能】将扩展密钥编码为标准 Base58Check 格式（xprv / xpub）
func (k *ExtendedKey) String() string {
	var raw [78]byte
	if k.isPrivate {
		copy(raw[0:4], xprvVersion[:])
		raw[45] = 0x00
		copy(raw[46:78], k.key)
	} else {
		copy(raw[0:4], xpubVersion[:])
		copy(raw[45:78], k.key)
	}
	raw[4] = k.depth
	copy(raw[5:9], k.parentFP[:])
	binary.BigEndian.PutUint32(raw[9:13], k.childNumber)
	copy(raw[13:45], k.chainCode)
	return base58CheckEncode(raw[:])
}

// 【功能】从标准 Base58Check 字符串解析 xprv 或 xpub 扩展密钥
func ParseExtendedKey(encoded string) (*ExtendedKey, error) {
	raw, err := base58CheckDecode(strings.TrimSpace(encoded))
	if err != nil || len(raw) != 78 {
		return nil, ErrInvalidExtendedKey
	}
	var ver [4]byte
	copy(ver[:], raw[0:4])
	var isPrivate bool
	var keyBytes []byte
	switch ver {
	case xprvVersion:
		if raw[45] != 0x00 {
			return nil, ErrInvalidExtendedKey
		}
		isPrivate = true
		keyBytes = append([]byte(nil), raw[46:78]...)
		k := new(big.Int).SetBytes(keyBytes)
		if k.Sign() == 0 || k.Cmp(curveOrder) >= 0 {
			return nil, ErrInvalidExtendedKey
		}
	case xpubVersion:
		isPrivate = false
		keyBytes = append([]byte(nil), raw[45:78]...)
		if _, err := secp256k1.ParsePubKey(keyBytes); err != nil {
			return nil, ErrInvalidExtendedKey
		}
	default:
		return nil, ErrInvalidExtendedKey
	}
	var parentFP [4]byte
	copy(parentFP[:], raw[5:9])
	return &ExtendedKey{
		key:         keyBytes,
		chainCode:   append([]byte(nil), raw[13:45]...),
		depth:       raw[4],
		parentFP:    parentFP,
		childNumber: binary.BigEndian.Uint32(raw[9:13]),
		isPrivate:   isPrivate,
	}, nil
}

// 【功能】由 32 字节 secp256k1 私钥计算 33 字节压缩公钥
func compressedPubKeyFromPriv(priv []byte) ([]byte, error) {
	if len(priv) != 32 {
		return nil, ErrInvalidExtendedKey
	}
	return secp256k1.PrivKeyFromBytes(priv).PubKey().SerializeCompressed(), nil
}

// 【功能】计算父公钥的 4 字节 BIP-32 指纹
func keyFingerprint(compressedPub []byte) [4]byte {
	h := sha256.Sum256(compressedPub)
	var fp [4]byte
	copy(fp[:], ripemd160Sum(h[:])[:4])
	return fp
}

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// 【功能】执行 Base58Check 编码（附带 4 字节双 SHA256 校验和）
func base58CheckEncode(payload []byte) string {
	first := sha256.Sum256(payload)
	second := sha256.Sum256(first[:])
	full := make([]byte, len(payload)+4)
	copy(full, payload)
	copy(full[len(payload):], second[:4])

	x := new(big.Int).SetBytes(full)
	base := big.NewInt(58)
	mod := new(big.Int)
	var out []byte
	for x.Sign() > 0 {
		x.QuoRem(x, base, mod)
		out = append(out, base58Alphabet[mod.Int64()])
	}
	for _, b := range full {
		if b != 0 {
			break
		}
		out = append(out, base58Alphabet[0])
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

// 【功能】执行 Base58Check 解码并校验 4 字节双 SHA256 校验和
func base58CheckDecode(s string) ([]byte, error) {
	if s == "" {
		return nil, ErrInvalidExtendedKey
	}
	x := big.NewInt(0)
	base := big.NewInt(58)
	for i := 0; i < len(s); i++ {
		idx := strings.IndexByte(base58Alphabet, s[i])
		if idx < 0 {
			return nil, ErrInvalidExtendedKey
		}
		x.Mul(x, base)
		x.Add(x, big.NewInt(int64(idx)))
	}
	decoded := x.Bytes()
	leadingZeros := 0
	for leadingZeros < len(s) && s[leadingZeros] == base58Alphabet[0] {
		leadingZeros++
	}
	full := make([]byte, leadingZeros+len(decoded))
	copy(full[leadingZeros:], decoded)
	if len(full) < 4 {
		return nil, ErrInvalidExtendedKey
	}
	payload := full[:len(full)-4]
	checksum := full[len(full)-4:]
	first := sha256.Sum256(payload)
	second := sha256.Sum256(first[:])
	for i := 0; i < 4; i++ {
		if checksum[i] != second[i] {
			return nil, ErrInvalidExtendedKey
		}
	}
	return payload, nil
}
