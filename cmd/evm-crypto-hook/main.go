package main

import (
	"context"
	"crypto/rand"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/WhiteKnightK/evm-crypto-hook/internal/gateway"
	"github.com/WhiteKnightK/evm-crypto-hook/internal/hdwallet"
)

// 【功能】解析子命令并启动加密收款网关服务或执行离线加密 Keystore 初始化
func main() {
	if len(os.Args) > 1 && os.Args[1] == "init-keystore" {
		runInitKeystore(os.Args[2:])
		return
	}
	runServe()
}

// 【功能】离线生成 256 位高熵 BIP-32 主种子并输出 AES-256-GCM 加密 Keystore 与线上只读 ACCOUNT_XPUB
func runInitKeystore(args []string) {
	fs := flag.NewFlagSet("init-keystore", flag.ExitOnError)
	outPath := fs.String("out", "./data/hd-keystore.json", "Output path for encrypted scrypt-aes256gcm keystore")
	accountPath := fs.String("path", hdwallet.DefaultAccountPath, "BIP-44 account derivation path")
	_ = fs.Parse(args)

	pass := strings.TrimSpace(os.Getenv("KEYSTORE_PASSPHRASE"))
	if len(pass) < 12 {
		log.Fatalf("KEYSTORE_PASSPHRASE environment variable must be at least 12 characters")
	}

	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		log.Fatalf("failed to read cryptographic randomness: %v", err)
	}
	defer func() {
		for i := range seed {
			seed[i] = 0
		}
	}()

	rawJSON, xpub, err := hdwallet.EncryptSeedKeystore(seed, pass, *accountPath)
	if err != nil {
		log.Fatalf("encrypt keystore failed: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o700); err != nil {
		log.Fatalf("create directory failed: %v", err)
	}
	if err := os.WriteFile(*outPath, rawJSON, 0o600); err != nil {
		log.Fatalf("write keystore failed: %v", err)
	}

	fmt.Printf("Encrypted keystore written to: %s (chmod 0600)\n", *outPath)
	fmt.Printf("ACCOUNT_XPUB=%s\n", xpub)
}

// 【功能】启动 HTTP API 监听与多链 EVM 扫描/Webhook/归集守护进程
func runServe() {
	listenAddr := strings.TrimSpace(os.Getenv("LISTEN_ADDR"))
	if listenAddr == "" {
		listenAddr = "127.0.0.1:3210"
	}
	dbPath := strings.TrimSpace(os.Getenv("DB_PATH"))
	if dbPath == "" {
		dbPath = "./data/crypto-hook.db"
	}
	apiKey := strings.TrimSpace(os.Getenv("API_KEY"))
	if apiKey == "" {
		log.Fatalf("API_KEY environment variable is required")
	}
	webhookSecret := strings.TrimSpace(os.Getenv("WEBHOOK_SECRET"))
	if webhookSecret == "" {
		log.Fatalf("WEBHOOK_SECRET environment variable is required")
	}

	store, err := gateway.OpenStore(dbPath)
	if err != nil {
		log.Fatalf("open sqlite store failed: %v", err)
	}
	defer store.Close()

	engine := gateway.NewEngine(store, webhookSecret)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go engine.Run(ctx)

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           gateway.NewServer(store, engine, apiKey),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	cfg := store.GetRuntimeConfig()
	log.Printf("[evm-crypto-hook] listening on %s (mode=%s, chains=%s)", listenAddr, gateway.ResolveMode(cfg), cfg.EnabledChains)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("http server exited: %v", err)
	}
}
