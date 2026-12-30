package gateway

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/shopspring/decimal"
)

type Server struct {
	store             *Store
	engine            *Engine
	apiKey            string
	allowLocalWebhook bool
	mux               *http.ServeMux
}

// 【功能】构造带鉴权与多链累计/结算校验路由的 HTTP API 服务端实例
func NewServer(store *Store, engine *Engine, apiKey string) *Server {
	s := &Server{
		store:             store,
		engine:            engine,
		apiKey:            strings.TrimSpace(apiKey),
		allowLocalWebhook: strings.EqualFold(strings.TrimSpace(os.Getenv("ALLOW_LOCAL_WEBHOOK")), "true"),
		mux:               http.NewServeMux(),
	}
	s.mux.HandleFunc("GET /health", s.handleHealth)
	s.mux.HandleFunc("POST /api/v1/orders", s.requireAuth(s.handleCreateOrder))
	s.mux.HandleFunc("GET /api/v1/orders/{merchantOrderNo}", s.requireAuth(s.handleGetOrder))
	s.mux.HandleFunc("POST /api/v1/orders/{merchantOrderNo}/submit-tx", s.requireAuth(s.handleSubmitOrderTx))
	s.mux.HandleFunc("POST /api/v1/orders/{merchantOrderNo}/confirm", s.requireAuth(s.handleConfirmOrder))
	s.mux.HandleFunc("GET /api/v1/admin/config", s.requireAuth(s.handleGetConfig))
	s.mux.HandleFunc("PUT /api/v1/admin/config", s.requireAuth(s.handleUpdateConfig))
	s.mux.HandleFunc("GET /api/v1/admin/deposits", s.requireAuth(s.handleAdminDeposits))
	s.mux.HandleFunc("GET /api/v1/admin/hot-wallet", s.requireAuth(s.handleAdminHotWallet))
	s.mux.HandleFunc("POST /api/v1/admin/sweep", s.requireAuth(s.handleAdminSweep))
	s.mux.HandleFunc("GET /api/v1/admin/wallet/overview", s.requireAuth(s.handleAdminWalletOverview))
	s.mux.HandleFunc("POST /api/v1/admin/wallet/scan-live", s.requireAuth(s.handleAdminScanLiveBalances))
	s.mux.HandleFunc("GET /api/v1/admin/wallet/children/{derivationIndex}/balances", s.requireAuth(s.handleAdminChildBalances))
	s.mux.HandleFunc("POST /api/v1/admin/wallet/reclaim-gas", s.requireAuth(s.handleAdminReclaimGas))
	s.mux.HandleFunc("POST /api/v1/admin/deposits/{depositID}/retry-sweep", s.requireAuth(s.handleAdminRetryDepositSweep))
	s.mux.HandleFunc("POST /api/v1/admin/deposits/{depositID}/risk-action", s.requireAuth(s.handleAdminResolveDepositRisk))
	return s
}

// 【功能】实现 http.Handler 接口
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

// 【功能】恒定时间校验请求头中的 API Key（支持 X-Api-Key 或 Authorization Bearer）
func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.apiKey == "" {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "server API_KEY is not configured"})
			return
		}
		provided := strings.TrimSpace(r.Header.Get("X-Api-Key"))
		if provided == "" {
			auth := strings.TrimSpace(r.Header.Get("Authorization"))
			if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
				provided = strings.TrimSpace(auth[7:])
			}
		}
		if len(provided) != len(s.apiKey) || subtle.ConstantTimeCompare([]byte(provided), []byte(s.apiKey)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		next(w, r)
	}
}

// 【功能】返回网关运行状态、当前收款模式、热钱包归集状态与已启用 EVM 链列表
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.GetRuntimeConfig()
	mode := ResolveMode(cfg)
	chains := ResolveActiveChains(cfg.EnabledChains)
	hotWallet := ""
	keystoreLoaded := false
	if s.engine != nil {
		hotWallet = s.engine.HotGasWalletAddress()
		keystoreLoaded = s.engine.KeystoreLoaded()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"configured":          mode != ModeUnconfigured,
		"mode":                mode,
		"keystore_loaded":     keystoreLoaded,
		"hot_gas_wallet":      hotWallet,
		"cny_usd_rate":        cfg.CnyUsdRate,
		"enabled_chains":      cfg.EnabledChains,
		"networks":            chains,
	})
}

type createOrderRequest struct {
	MerchantOrderNo string  `json:"merchant_order_no"`
	AmountUSD       string  `json:"amount_usd"`
	AmountCNY       float64 `json:"amount_cny"`
	NotifyURL       string  `json:"notify_url"`
	TTLSeconds      int     `json:"ttl_seconds"`
}

// 【功能】创建或幂等获取待支付加密收款订单并返回专属收款地址与多链代币列表
func (s *Server) handleCreateOrder(w http.ResponseWriter, r *http.Request) {
	var req createOrderRequest
	if err := readJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	merchantNo := strings.TrimSpace(req.MerchantOrderNo)
	if len(merchantNo) < 3 || len(merchantNo) > 80 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid merchant_order_no"})
		return
	}

	cfg := s.store.GetRuntimeConfig()
	var amountUSD decimal.Decimal
	if strings.TrimSpace(req.AmountUSD) != "" {
		parsed, err := decimal.NewFromString(strings.TrimSpace(req.AmountUSD))
		if err != nil || parsed.LessThanOrEqual(decimal.Zero) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid amount_usd"})
			return
		}
		amountUSD = parsed
	} else if req.AmountCNY > 0 {
		rate := cfg.CnyUsdRate
		if rate <= 0 {
			rate = 7.20
		}
		amountUSD = decimal.NewFromFloat(req.AmountCNY / rate).Round(2)
	} else {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "amount_usd or amount_cny is required"})
		return
	}

	notifyURL := strings.TrimSpace(req.NotifyURL)
	if notifyURL != "" {
		if err := validateWebhookURL(notifyURL, s.allowLocalWebhook); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}

	ord, err := s.store.CreateOrGetOrder(CreateOrderInput{
		MerchantOrderNo: merchantNo,
		AmountUSD:       amountUSD,
		AmountCNY:       req.AmountCNY,
		NotifyURL:       notifyURL,
		TTLSeconds:      req.TTLSeconds,
	})
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"order":    ord,
		"networks": ResolveActiveChains(cfg.EnabledChains),
	})
}

// 【功能】按商户订单号查询单笔加密订单实时累计入账明细（支持 ?scan=1 自动节流探测或 ?scan=force 强制全链扫描）
func (s *Server) handleGetOrder(w http.ResponseWriter, r *http.Request) {
	merchantNo := strings.TrimSpace(r.PathValue("merchantOrderNo"))
	if merchantNo == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "merchantOrderNo is required"})
		return
	}
	if _, ok := s.store.GetOrderByMerchantNo(merchantNo); !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "order not found"})
		return
	}
	scanParam := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("scan")))
	if s.engine != nil && (scanParam == "1" || scanParam == "auto" || scanParam == "force" || scanParam == "true") {
		s.engine.ScanOrderDeposits(r.Context(), merchantNo, scanParam == "force")
	}
	ord, _ := s.store.GetOrderByMerchantNo(merchantNo)
	if ord.Status == "confirming" && ord.Mode == string(ModeSingleWallet) && ord.TxHash != "" && ord.DetectedChainID > 0 && s.engine != nil {
		if refreshed, err := s.engine.VerifySubmittedTx(r.Context(), merchantNo, ord.DetectedChainID, ord.TxHash); err == nil && refreshed.OrderID != "" {
			ord = refreshed
		}
	}
	cfg := s.store.GetRuntimeConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"order":    ord,
		"networks": ResolveActiveChains(cfg.EnabledChains),
	})
}

type submitTxRequest struct {
	ChainID int64  `json:"chain_id"`
	TxHash  string `json:"tx_hash"`
}

// 【功能】接收前端钱包连接器提交的链上交易哈希并立即拉取回执累加多链入账金额
func (s *Server) handleSubmitOrderTx(w http.ResponseWriter, r *http.Request) {
	merchantNo := strings.TrimSpace(r.PathValue("merchantOrderNo"))
	if merchantNo == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "merchantOrderNo is required"})
		return
	}
	var req submitTxRequest
	if err := readJSONBody(r, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	txHash := strings.TrimSpace(req.TxHash)
	if req.ChainID <= 0 || len(txHash) != 66 || !strings.HasPrefix(strings.ToLower(txHash), "0x") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid chain_id or tx_hash"})
		return
	}
	if _, ok := s.store.GetOrderByMerchantNo(merchantNo); !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "order not found"})
		return
	}
	var ord CryptoOrder
	if s.engine != nil {
		updated, err := s.engine.VerifySubmittedTx(r.Context(), merchantNo, req.ChainID, txHash)
		if err == nil && updated.OrderID != "" {
			ord = updated
		}
	}
	if ord.OrderID == "" {
		ord, _ = s.store.GetOrderByMerchantNo(merchantNo)
	}
	cfg := s.store.GetRuntimeConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"order":    ord,
		"networks": ResolveActiveChains(cfg.EnabledChains),
	})
}

// 【功能】在用户点击确认结算时强制扫描全部启用链并检查累计实收金额是否够付（不够提示补差，多了提示联系管理员退差）
func (s *Server) handleConfirmOrder(w http.ResponseWriter, r *http.Request) {
	merchantNo := strings.TrimSpace(r.PathValue("merchantOrderNo"))
	if merchantNo == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "merchantOrderNo is required"})
		return
	}
	var (
		ord CryptoOrder
		res SettlementCheckResult
		err error
	)
	if s.engine != nil {
		ord, res, err = s.engine.ConfirmOrder(r.Context(), merchantNo)
	} else {
		ord, res, err = s.store.ConfirmOrderSettlement(merchantNo)
	}
	if errors.Is(err, os.ErrNotExist) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "order not found"})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	cfg := s.store.GetRuntimeConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"order":      ord,
		"settlement": res,
		"networks":   ResolveActiveChains(cfg.EnabledChains),
	})
}

// 【功能】读取管理端运行时配置
func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.GetRuntimeConfig()
	mode := ResolveMode(cfg)
	writeJSON(w, http.StatusOK, map[string]any{
		"configured": mode != ModeUnconfigured,
		"mode":       mode,
		"config":     cfg,
		"networks":   ResolveActiveChains(cfg.EnabledChains),
	})
}

// 【功能】热更新管理端运行时收款地址、xpub、启用链与折算汇率
func (s *Server) handleUpdateConfig(w http.ResponseWriter, r *http.Request) {
	var patch RuntimeConfig
	if err := readJSONBody(r, &patch); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	updated, err := s.store.UpdateRuntimeConfig(patch)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	mode := ResolveMode(updated)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"configured": mode != ModeUnconfigured,
		"mode":       mode,
		"config":     updated,
		"networks":   ResolveActiveChains(updated.EnabledChains),
	})
}

// 【功能】查看当前待归集至主金库的 HD 子地址收款桶状态
func (s *Server) handleAdminDeposits(w http.ResponseWriter, r *http.Request) {
	buckets, err := s.store.ListSweepableBuckets()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	hotWallet := ""
	keystoreLoaded := false
	if s.engine != nil {
		hotWallet = s.engine.HotGasWalletAddress()
		keystoreLoaded = s.engine.KeystoreLoaded()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"keystore_loaded":   keystoreLoaded,
		"hot_gas_wallet":    hotWallet,
		"pending_sweep_cnt": len(buckets),
		"buckets":           buckets,
	})
}

// 【功能】查看 Base 主热钱包实时原生 ETH 余额与全链待归集概览
func (s *Server) handleAdminHotWallet(w http.ResponseWriter, r *http.Request) {
	info := map[string]any{}
	if s.engine != nil {
		info = s.engine.InspectBaseHotWallet(r.Context())
	}
	buckets, _ := s.store.ListSweepableBuckets()
	info["pending_sweep_cnt"] = len(buckets)
	writeJSON(w, http.StatusOK, info)
}

// 【功能】手动触发一次全链待归集子地址稳定币归集任务
func (s *Server) handleAdminSweep(w http.ResponseWriter, r *http.Request) {
	swept := 0
	if s.engine != nil {
		swept = s.engine.TriggerAutoSweep(r.Context())
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"swept_count": swept,
	})
}

// 【功能】校验回调 URL 防止内网 SSRF（仅在显式允许同机回调时放行 127.0.0.1/localhost）
func validateWebhookURL(raw string, allowLocal bool) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("invalid notify_url")
	}
	host := strings.ToLower(u.Hostname())
	isLocal := host == "127.0.0.1" || host == "localhost" || host == "::1"
	if isLocal {
		if !allowLocal {
			return errors.New("localhost notify_url requires ALLOW_LOCAL_WEBHOOK=true")
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return errors.New("invalid notify_url scheme")
		}
		return nil
	}
	if u.Scheme != "https" {
		return errors.New("external notify_url must use https")
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			return errors.New("private IP notify_url is forbidden")
		}
	}
	return nil
}

// 【功能】安全解析最大 64KB 的 JSON 请求体
func readJSONBody(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	if err := dec.Decode(dst); err != nil {
		return errors.New("invalid JSON request body")
	}
	return nil
}

// 【功能】统一序列化并输出 JSON HTTP 响应
func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
