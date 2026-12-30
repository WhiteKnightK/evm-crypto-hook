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

// 【功能】构造带鉴权与路由的 HTTP API 服务端实例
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
	s.mux.HandleFunc("GET /api/v1/admin/config", s.requireAuth(s.handleGetConfig))
	s.mux.HandleFunc("PUT /api/v1/admin/config", s.requireAuth(s.handleUpdateConfig))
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

// 【功能】返回网关运行状态、当前收款模式与已启用 EVM 链列表
func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.GetRuntimeConfig()
	mode := ResolveMode(cfg)
	chains := ResolveActiveChains(cfg.EnabledChains)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"configured":     mode != ModeUnconfigured,
		"mode":           mode,
		"cny_usd_rate":   cfg.CnyUsdRate,
		"enabled_chains": cfg.EnabledChains,
		"networks":       chains,
	})
}

type createOrderRequest struct {
	MerchantOrderNo string  `json:"merchant_order_no"`
	AmountUSD       string  `json:"amount_usd"`
	AmountCNY       float64 `json:"amount_cny"`
	NotifyURL       string  `json:"notify_url"`
	TTLSeconds      int     `json:"ttl_seconds"`
}

// 【功能】创建或幂等获取待支付加密收款订单并返回二维码地址与多链代币列表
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

// 【功能】按商户订单号查询单笔加密订单实时状态与确认进度
func (s *Server) handleGetOrder(w http.ResponseWriter, r *http.Request) {
	merchantNo := strings.TrimSpace(r.PathValue("merchantOrderNo"))
	if merchantNo == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "merchantOrderNo is required"})
		return
	}
	ord, ok := s.store.GetOrderByMerchantNo(merchantNo)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "order not found"})
		return
	}
	if ord.Status == "confirming" && ord.TxHash != "" && ord.DetectedChainID > 0 && s.engine != nil {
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

// 【功能】接收前端钱包提交的链上交易哈希并立即触发单笔交易回执验真与确认推进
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
