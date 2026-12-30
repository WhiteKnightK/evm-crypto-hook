package hdwallet

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ripemd160"
	"golang.org/x/crypto/scrypt"
)

const (
	DefaultAccountPath = "m/44'/60'/0'/0"
	keystoreVersion    = 1
)

type encryptedKeystore struct {
	Version     int    `json:"version"`
	AccountPath string `json:"account_path"`
	AccountXPub string `json:"account_xpub"`
	KDF         string `json:"kdf"`
	ScryptN     int    `json:"scrypt_n"`
	ScryptR     int    `json:"scrypt_r"`
	ScryptP     int    `json:"scrypt_p"`
	SaltHex     string `json:"salt_hex"`
	NonceHex    string `json:"nonce_hex"`
	CipherHex   string `json:"cipher_hex"`
}

// 【功能】计算 RIPEMD-160 摘要以生成标准 BIP-32 父公钥指纹
func ripemd160Sum(data []byte) []byte {
	h := ripemd160.New()
	_, _ = h.Write(data)
	return h.Sum(nil)
}

// 【功能】使用 scrypt + AES-256-GCM 加密主种子并生成可持久化保存的 keystore JSON 与对应 xpub
func EncryptSeedKeystore(seed []byte, passphrase string, accountPath string) ([]byte, string, error) {
	if strings.TrimSpace(passphrase) == "" {
		return nil, "", errors.New("hdwallet: keystore passphrase is required")
	}
	if accountPath == "" {
		accountPath = DefaultAccountPath
	}
	master, err := NewMaster(seed)
	if err != nil {
		return nil, "", err
	}
	defer master.Zero()
	acctPriv, err := master.DerivePath(accountPath)
	if err != nil {
		return nil, "", err
	}
	defer acctPriv.Zero()
	acctPub, err := acctPriv.Neuter()
	if err != nil {
		return nil, "", err
	}

	salt := make([]byte, 32)
	if _, err := rand.Read(salt); err != nil {
		return nil, "", err
	}
	const scryptN, scryptR, scryptP = 1 << 15, 8, 1
	aesKey, err := scrypt.Key([]byte(passphrase), salt, scryptN, scryptR, scryptP, 32)
	if err != nil {
		return nil, "", err
	}
	defer func() {
		for i := range aesKey {
			aesKey[i] = 0
		}
	}()
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, "", err
	}
	cipherText := gcm.Seal(nil, nonce, seed, []byte(accountPath))
	doc := encryptedKeystore{
		Version:     keystoreVersion,
		AccountPath: accountPath,
		AccountXPub: acctPub.String(),
		KDF:         "scrypt-aes256gcm",
		ScryptN:     scryptN,
		ScryptR:     scryptR,
		ScryptP:     scryptP,
		SaltHex:     hex.EncodeToString(salt),
		NonceHex:    hex.EncodeToString(nonce),
		CipherHex:   hex.EncodeToString(cipherText),
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, "", err
	}
	return raw, acctPub.String(), nil
}

// 【功能】解密 keystore JSON 并在内存中派生账号级扩展私钥（供归集签名进程按需派生子私钥）
func DecryptAccountPrivateKey(keystoreJSON []byte, passphrase string) (*ExtendedKey, string, error) {
	if strings.TrimSpace(passphrase) == "" {
		return nil, "", errors.New("hdwallet: keystore passphrase is required")
	}
	var doc encryptedKeystore
	if err := json.Unmarshal(keystoreJSON, &doc); err != nil {
		return nil, "", fmt.Errorf("hdwallet: parse keystore: %w", err)
	}
	if doc.Version != keystoreVersion || doc.KDF != "scrypt-aes256gcm" {
		return nil, "", errors.New("hdwallet: unsupported keystore format")
	}
	salt, err := hex.DecodeString(doc.SaltHex)
	if err != nil {
		return nil, "", fmt.Errorf("hdwallet: invalid keystore salt: %w", err)
	}
	nonce, err := hex.DecodeString(doc.NonceHex)
	if err != nil {
		return nil, "", fmt.Errorf("hdwallet: invalid keystore nonce: %w", err)
	}
	cipherText, err := hex.DecodeString(doc.CipherHex)
	if err != nil {
		return nil, "", fmt.Errorf("hdwallet: invalid keystore ciphertext: %w", err)
	}
	aesKey, err := scrypt.Key([]byte(passphrase), salt, doc.ScryptN, doc.ScryptR, doc.ScryptP, 32)
	if err != nil {
		return nil, "", err
	}
	defer func() {
		for i := range aesKey {
			aesKey[i] = 0
		}
	}()
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", err
	}
	seed, err := gcm.Open(nil, nonce, cipherText, []byte(doc.AccountPath))
	if err != nil {
		return nil, "", errors.New("hdwallet: invalid keystore passphrase or corrupted payload")
	}
	defer func() {
		for i := range seed {
			seed[i] = 0
		}
	}()
	master, err := NewMaster(seed)
	if err != nil {
		return nil, "", err
	}
	defer master.Zero()
	acctPriv, err := master.DerivePath(doc.AccountPath)
	if err != nil {
		return nil, "", err
	}
	acctPub, err := acctPriv.Neuter()
	if err != nil {
		acctPriv.Zero()
		return nil, "", err
	}
	if doc.AccountXPub != "" && acctPub.String() != doc.AccountXPub {
		acctPriv.Zero()
		return nil, "", errors.New("hdwallet: decrypted key does not match keystore xpub")
	}
	return acctPriv, acctPub.String(), nil
}

// 【功能】从本地加密 keystore 文件加载账号级扩展私钥
func LoadAccountPrivateKeyFromFile(path, passphrase string) (*ExtendedKey, string, error) {
	cleaned := filepath.Clean(strings.TrimSpace(path))
	if cleaned == "" || cleaned == "." {
		return nil, "", errors.New("hdwallet: keystore path is required")
	}
	raw, err := os.ReadFile(cleaned)
	if err != nil {
		return nil, "", err
	}
	return DecryptAccountPrivateKey(raw, passphrase)
}
