package hdwallet

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

const (
	DefaultOFACETHListURL = "https://raw.githubusercontent.com/0xB10C/ofac-sanctioned-digital-currency-addresses/lists/sanctioned_addresses_ETH.json"
	DefaultGoPlusBaseURL  = "https://api.gopluslabs.io"
	defaultOFACRefreshTTL = 6 * time.Hour
)

type AddressRiskResult struct {
	Blocked bool
	Source  string
	Reason  string
}

type AddressRiskScreener struct {
	OFACURL       string
	GoPlusBaseURL string
	HTTPClient    *http.Client
	RefreshTTL    time.Duration

	mu          sync.RWMutex
	ofacAddrs   map[string]struct{}
	ofacUpdated time.Time
}

var DefaultRiskScreener = NewAddressRiskScreener()

// 【功能】构造带默认 OFAC 开源地址库与 GoPlus 免费恶意地址接口的双层风控检测器
func NewAddressRiskScreener() *AddressRiskScreener {
	return &AddressRiskScreener{
		OFACURL:       DefaultOFACETHListURL,
		GoPlusBaseURL: DefaultGoPlusBaseURL,
		HTTPClient:    &http.Client{Timeout: 3 * time.Second},
		RefreshTTL:    defaultOFACRefreshTTL,
		ofacAddrs:     make(map[string]struct{}),
	}
}

// 【功能】从 GitHub 开源仓库拉取最新 OFAC 制裁以太坊地址列表并缓存至内存
func (s *AddressRiskScreener) RefreshOFAC(ctx context.Context) error {
	if s == nil || strings.TrimSpace(s.OFACURL) == "" {
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.OFACURL, nil)
	if err != nil {
		return err
	}
	client := s.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ofac feed returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	var rawList []string
	if err := json.Unmarshal(body, &rawList); err != nil {
		return err
	}
	parsed := make(map[string]struct{}, len(rawList))
	for _, item := range rawList {
		norm := strings.ToLower(strings.TrimSpace(item))
		if common.IsHexAddress(norm) {
			parsed[norm] = struct{}{}
		}
	}
	if len(parsed) == 0 {
		return nil
	}
	s.mu.Lock()
	s.ofacAddrs = parsed
	s.ofacUpdated = time.Now()
	s.mu.Unlock()
	return nil
}

// 【功能】按需懒刷新本地 OFAC 内存缓存并判断地址是否命中官方制裁名单
func (s *AddressRiskScreener) isOFACSanctioned(ctx context.Context, normAddr string) bool {
	if s == nil {
		return false
	}
	ttl := s.RefreshTTL
	if ttl <= 0 {
		ttl = defaultOFACRefreshTTL
	}
	s.mu.RLock()
	needRefresh := s.ofacUpdated.IsZero() || time.Since(s.ofacUpdated) >= ttl
	s.mu.RUnlock()
	if needRefresh {
		rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		_ = s.RefreshOFAC(rctx)
		cancel()
	}
	s.mu.RLock()
	_, hit := s.ofacAddrs[normAddr]
	s.mu.RUnlock()
	return hit
}

// 【功能】调用 GoPlus Security 免费恶意地址接口检测明确的高危黑灰产标签
func (s *AddressRiskScreener) checkGoPlus(ctx context.Context, chainID int64, normAddr string) AddressRiskResult {
	if s == nil || strings.TrimSpace(s.GoPlusBaseURL) == "" || chainID <= 0 {
		return AddressRiskResult{}
	}
	endpoint := fmt.Sprintf("%s/api/v1/address_security/%s?chain_id=%d", strings.TrimRight(s.GoPlusBaseURL, "/"), normAddr, chainID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return AddressRiskResult{}
	}
	client := s.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Second}
	}
	resp, err := client.Do(req)
	if err != nil {
		return AddressRiskResult{}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return AddressRiskResult{}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return AddressRiskResult{}
	}
	var payload struct {
		Code   int               `json:"code"`
		Result map[string]string `json:"result"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || payload.Code != 1 || len(payload.Result) == 0 {
		return AddressRiskResult{}
	}

	highConfidenceFlags := []struct {
		key   string
		label string
	}{
		{"sanctioned", "sanctioned_address"},
		{"stealing_attack", "theft_or_hack"},
		{"money_laundering", "money_laundering"},
		{"cybercrime", "cybercrime"},
		{"financial_crime", "financial_crime"},
		{"darkweb_transactions", "darkweb"},
		{"blackmail_activities", "blackmail"},
		{"phishing_activities", "phishing"},
	}
	var hits []string
	for _, f := range highConfidenceFlags {
		if strings.TrimSpace(payload.Result[f.key]) == "1" {
			hits = append(hits, f.label)
		}
	}
	if len(hits) == 0 {
		return AddressRiskResult{}
	}
	return AddressRiskResult{
		Blocked: true,
		Source:  "goplus",
		Reason:  "GoPlus confirmed high-risk wallet: " + strings.Join(hits, ", "),
	}
}

// 【功能】执行完整双层风控筛查（本地黑名单 → GitHub 开源 OFAC 名单 → GoPlus 免费接口）
func (s *AddressRiskScreener) ScreenAddress(ctx context.Context, chainID int64, fromAddress string, localBlacklist map[string]struct{}) AddressRiskResult {
	norm := strings.ToLower(strings.TrimSpace(fromAddress))
	if !common.IsHexAddress(norm) {
		return AddressRiskResult{}
	}
	if _, hit := localBlacklist[norm]; hit {
		return AddressRiskResult{
			Blocked: true,
			Source:  "local_blacklist",
			Reason:  "Sender address is on admin blacklist",
		}
	}
	if s.isOFACSanctioned(ctx, norm) {
		return AddressRiskResult{
			Blocked: true,
			Source:  "ofac_github",
			Reason:  "Sender address is on OFAC SDN sanctions list",
		}
	}
	return s.checkGoPlus(ctx, chainID, norm)
}
