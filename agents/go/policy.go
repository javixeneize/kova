package kova

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const defaultPolicyTimeout = 3 * time.Second

// Policy matches spec/protocol/policy.schema.json returned by GET /api/policy?service=<name>.
// Nil pointer fields inherit the agent's local startup environment variables.
type Policy struct {
	Service       string    `json:"service,omitempty"`
	Version       int       `json:"version,omitempty"`
	Source        string    `json:"source,omitempty"`
	Enabled       *bool     `json:"enabled"`
	Mode          *string   `json:"mode"`
	BlockRules    *[]string `json:"block_rules"`
	UnblockRules  *[]string `json:"unblock_rules"`
	DisabledRules *[]string `json:"disabled_rules"`
	ExcludePaths  *[]string `json:"exclude_paths"`
	UpdatedAt     *string   `json:"updated_at"`
}

// PolicyEndpoint returns the collector policy endpoint URL for service.
func PolicyEndpoint(collector, service string) (string, error) {
	base, err := ValidateCollectorURL(collector)
	if err != nil {
		return "", err
	}
	svc := strings.TrimSpace(service)
	if svc == "" {
		svc = "*"
	}
	return base + "/api/policy?service=" + url.QueryEscape(svc), nil
}

type policyPoller struct {
	mu        sync.Mutex
	targetURL string
	token     string
	etag      string
	onPolicy  func(*Policy)
	stopCh    chan struct{}
	client    *http.Client
}

var defaultPolicyPoller = newPolicyPoller()

func newPolicyPoller() *policyPoller {
	return &policyPoller{
		client: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (p *policyPoller) Configure(collector, authToken, service string, pollSeconds int, callback func(*Policy)) {
	p.mu.Lock()
	if p.stopCh != nil {
		close(p.stopCh)
		p.stopCh = nil
	}
	p.etag = ""
	p.token = strings.TrimSpace(authToken)
	p.onPolicy = callback
	if strings.TrimSpace(collector) != "" {
		if ep, err := PolicyEndpoint(collector, service); err == nil {
			p.targetURL = ep
		} else {
			logDebug("ignoring invalid collector URL for policy polling %q: %v", collector, err)
			p.targetURL = ""
		}
	} else {
		p.targetURL = ""
	}
	if p.targetURL != "" && pollSeconds > 0 && p.onPolicy != nil {
		stopCh := make(chan struct{})
		p.stopCh = stopCh
		interval := time.Duration(pollSeconds) * time.Second
		go p.pollLoop(stopCh, interval)
	}
	p.mu.Unlock()
}

func (p *policyPoller) pollLoop(stopCh <-chan struct{}, interval time.Duration) {
	// Immediate non-blocking startup sync, then every interval.
	p.SyncOnce(defaultPolicyTimeout)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			p.SyncOnce(defaultPolicyTimeout)
		}
	}
}

func (p *policyPoller) SyncOnce(timeout time.Duration) bool {
	p.mu.Lock()
	urlStr := p.targetURL
	secret := p.token
	etag := p.etag
	callback := p.onPolicy
	p.mu.Unlock()

	if urlStr == "" || callback == nil {
		return false
	}
	if timeout <= 0 {
		timeout = defaultPolicyTimeout
	}
	if timeout < 50*time.Millisecond {
		timeout = 50 * time.Millisecond
	}
	if timeout > 5*time.Second {
		timeout = 5 * time.Second
	}

	var (
		statusCode int
		bodyBytes  []byte
		nextEtag   string
		reqErr     error
	)

	RunGuarded(func() {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
		if err != nil {
			reqErr = err
			return
		}
		req.Header.Set("Accept", "application/json")
		if secret != "" {
			req.Header.Set("Authorization", "Bearer "+secret)
		}
		if etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
		resp, err := p.client.Do(req)
		if err != nil {
			reqErr = err
			return
		}
		defer resp.Body.Close()
		statusCode = resp.StatusCode
		if statusCode == http.StatusNotModified {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			return
		}
		if statusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			return
		}
		nextEtag = strings.TrimSpace(resp.Header.Get("ETag"))
		bodyBytes, reqErr = io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	})

	if reqErr != nil {
		logDebug("policy poll failed for %s: %v", urlStr, reqErr)
		return false
	}
	if statusCode != http.StatusOK {
		if statusCode != http.StatusNotModified && statusCode != 0 {
			logDebug("policy poll HTTP %d from %s", statusCode, urlStr)
		}
		return false
	}

	var parsed Policy
	if err := json.Unmarshal(bodyBytes, &parsed); err != nil {
		logDebug("invalid JSON from policy endpoint %s: %v", urlStr, err)
		return false
	}

	p.mu.Lock()
	if p.targetURL != urlStr {
		p.mu.Unlock()
		return false
	}
	if nextEtag != "" {
		p.etag = nextEtag
	}
	p.mu.Unlock()

	callback(&parsed)
	return true
}

func (p *policyPoller) Reset() {
	p.mu.Lock()
	if p.stopCh != nil {
		close(p.stopCh)
		p.stopCh = nil
	}
	p.targetURL = ""
	p.token = ""
	p.etag = ""
	p.onPolicy = nil
	p.mu.Unlock()
}
