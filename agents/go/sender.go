package kova

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxBatch         = 50
	maxQueue         = 1000
	maxResponseBytes = 65536
	defaultTimeout   = 5 * time.Second
)

// HTTPStatusError indicates the collector responded with an unexpected 3xx/4xx/5xx status code.
type HTTPStatusError struct {
	StatusCode int
	Message    string
}

func (e *HTTPStatusError) Error() string {
	return e.Message
}

// RouteEntry describes a discovered HTTP endpoint reported to POST /api/routes.
type RouteEntry struct {
	Method  string `json:"method"`
	Path    string `json:"path"`
	Handler string `json:"handler,omitempty"`
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
}

// HitEntry reports request counts for one endpoint to POST /api/hits.
type HitEntry struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Count  int    `json:"count"`
}

// Sender streams findings, routes, and hits asynchronously to kova-server with freeze-safe Flush.
type Sender struct {
	mu              sync.Mutex
	baseURL         string
	token           string
	environment     string
	release         string
	requestTimeout    time.Duration
	hitsUnsupported   bool
	cryptoUnsupported bool
	queue             chan *Finding
	workerStarted   bool
	pendingFindings int
	idleCh          chan struct{}
	routeWG         sync.WaitGroup
	client          *http.Client
}

var defaultSender = newSender()

func newSender() *Sender {
	s := &Sender{
		requestTimeout: defaultTimeout,
		queue:          make(chan *Finding, maxQueue),
		client: &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	return s
}

// ValidateCollectorURL validates that raw is an http:// or https:// URL with a host.
func ValidateCollectorURL(raw string) (string, error) {
	cleaned := strings.TrimSpace(raw)
	if cleaned == "" {
		return "", errors.New("collector URL is empty")
	}
	parsed, err := url.Parse(cleaned)
	if err != nil {
		return "", fmt.Errorf("invalid collector URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https") || parsed.Host == "" {
		return "", fmt.Errorf("collector URL must be http:// or https:// (got %q)", raw)
	}
	return strings.TrimRight(cleaned, "/"), nil
}

// Configure sets the collector base URL, Bearer token, and default HTTP timeout.
func (s *Sender) Configure(collector, authToken string, reqTimeout time.Duration) {
	s.ConfigureWithMetadata(collector, authToken, reqTimeout, "", "")
}

// ConfigureWithMetadata sets collector URL, Bearer token, HTTP timeout, and optional deployment tags.
func (s *Sender) ConfigureWithMetadata(collector, authToken string, reqTimeout time.Duration, envTag, releaseTag string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hitsUnsupported = false
	s.cryptoUnsupported = false
	if reqTimeout < 50*time.Millisecond {
		reqTimeout = defaultTimeout
	}
	if reqTimeout > defaultTimeout {
		reqTimeout = defaultTimeout
	}
	s.requestTimeout = reqTimeout
	s.token = strings.TrimSpace(authToken)
	s.environment = strings.TrimSpace(envTag)
	s.release = strings.TrimSpace(releaseTag)

	if strings.TrimSpace(collector) == "" {
		s.baseURL = ""
		return
	}
	validated, err := ValidateCollectorURL(collector)
	if err != nil {
		logDebug("ignoring invalid collector URL %q: %v", collector, err)
		s.baseURL = ""
		return
	}
	s.baseURL = validated
	s.ensureWorkerLocked()
}

func (s *Sender) ensureWorkerLocked() {
	if s.workerStarted {
		return
	}
	s.workerStarted = true
	q := s.queue
	go s.drainLoop(q)
}

func (s *Sender) drainLoop(q chan *Finding) {
	for first := range q {
		batch := make([]*Finding, 0, maxBatch)
		batch = append(batch, first)
	collect:
		for len(batch) < maxBatch {
			select {
			case next, ok := <-q:
				if !ok {
					break collect
				}
				batch = append(batch, next)
			default:
				break collect
			}
		}
		s.mu.Lock()
		target := s.baseURL
		tok := s.token
		timeout := s.requestTimeout
		s.mu.Unlock()

		if target != "" {
			if _, err := s.PostJSON(target+"/api/findings", batch, tok, timeout); err != nil {
				logDebug("could not send %d finding(s) to %s: %v", len(batch), target, err)
			}
		}
		s.completePending(len(batch))
	}
}

func (s *Sender) completePending(n int) {
	if n <= 0 {
		return
	}
	s.mu.Lock()
	s.pendingFindings -= n
	if s.pendingFindings < 0 {
		s.pendingFindings = 0
	}
	if s.pendingFindings == 0 && s.idleCh != nil {
		close(s.idleCh)
		s.idleCh = nil
	}
	s.mu.Unlock()
}

// Send enqueues a finding for delivery without blocking the caller.
func (s *Sender) Send(f *Finding) {
	if f == nil {
		return
	}
	s.mu.Lock()
	if s.baseURL == "" {
		s.mu.Unlock()
		return
	}
	s.ensureWorkerLocked()
	q := s.queue
	select {
	case q <- f:
		s.pendingFindings++
	default:
		logDebug("too many findings waiting for the collector; one was dropped")
	}
	s.mu.Unlock()
}

// SendRoutes reports discovered endpoints to POST /api/routes asynchronously (chunked to stay
// safely below collector batch limits).
func (s *Sender) SendRoutes(service, framework string, routes []RouteEntry) {
	if len(routes) == 0 {
		return
	}
	s.mu.Lock()
	target := s.baseURL
	tok := s.token
	envTag := s.environment
	relTag := s.release
	timeout := s.requestTimeout
	s.mu.Unlock()
	if target == "" {
		return
	}

	const maxRoutesChunk = 500
	for start := 0; start < len(routes); start += maxRoutesChunk {
		end := start + maxRoutesChunk
		if end > len(routes) {
			end = len(routes)
		}
		chunk := make([]RouteEntry, end-start)
		copy(chunk, routes[start:end])

		payload := map[string]any{
			"service":       service,
			"framework":     framework,
			"language":      Language,
			"agent_version": AgentVersion,
			"runtime":       RuntimeVersion(nil),
			"routes":        chunk,
		}
		if envTag != "" {
			payload["environment"] = envTag
		}
		if relTag != "" {
			payload["release"] = relTag
		}

		s.routeWG.Add(1)
		go func(p map[string]any, n int) {
			defer s.routeWG.Done()
			if _, err := s.PostJSON(target+"/api/routes", p, tok, timeout); err != nil {
				logDebug("could not send %d route(s) to %s: %v", n, target, err)
			}
		}(payload, len(chunk))
	}
}

// WaitForRoutes waits up to timeout for in-flight route discovery POSTs to complete.
func (s *Sender) WaitForRoutes(timeout time.Duration) {
	if timeout <= 0 {
		return
	}
	done := make(chan struct{})
	go func() {
		s.routeWG.Wait()
		close(done)
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-done:
	case <-timer.C:
	}
}

// PostHits sends accumulated route hit counts to POST /api/hits within timeout.
func (s *Sender) PostHits(service string, hits []HitEntry, timeout time.Duration) error {
	if len(hits) == 0 {
		return nil
	}
	s.mu.Lock()
	target := s.baseURL
	tok := s.token
	unsupported := s.hitsUnsupported
	if timeout <= 0 {
		timeout = s.requestTimeout
	}
	s.mu.Unlock()
	if target == "" || unsupported {
		return nil
	}

	payload := map[string]any{
		"service":  service,
		"language": Language,
		"hits":     hits,
	}
	_, err := s.PostJSON(target+"/api/hits", payload, tok, timeout)
	if err != nil {
		var statusErr *HTTPStatusError
		if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusNotFound {
			s.mu.Lock()
			s.hitsUnsupported = true
			s.mu.Unlock()
			return nil
		}
		return err
	}
	return nil
}

// PostCrypto sends observed runtime cryptographic assets (CBOM) to POST /api/crypto within timeout.
func (s *Sender) PostCrypto(service string, assets []CryptoAsset, timeout time.Duration) error {
	if len(assets) == 0 {
		return nil
	}
	s.mu.Lock()
	target := s.baseURL
	tok := s.token
	envTag := s.environment
	relTag := s.release
	unsupported := s.cryptoUnsupported
	if timeout <= 0 {
		timeout = s.requestTimeout
	}
	s.mu.Unlock()
	if target == "" || unsupported {
		return nil
	}

	payload := map[string]any{
		"service":  service,
		"language": Language,
		"assets":   assets,
	}
	if envTag != "" {
		payload["environment"] = envTag
	}
	if relTag != "" {
		payload["release"] = relTag
	}
	_, err := s.PostJSON(target+"/api/crypto", payload, tok, timeout)
	if err != nil {
		var statusErr *HTTPStatusError
		if errors.As(err, &statusErr) && statusErr.StatusCode == http.StatusNotFound {
			s.mu.Lock()
			s.cryptoUnsupported = true
			s.mu.Unlock()
			return nil
		}
		return err
	}
	return nil
}

// Flush waits up to timeout for queued/in-flight findings and route discovery to complete.
func (s *Sender) Flush(timeout time.Duration) {
	if timeout < 50*time.Millisecond {
		timeout = 50 * time.Millisecond
	}
	deadline := time.Now().Add(timeout)

	s.mu.Lock()
	pending := s.pendingFindings
	var waitCh chan struct{}
	if pending > 0 {
		if s.idleCh == nil {
			s.idleCh = make(chan struct{})
		}
		waitCh = s.idleCh
	}
	s.mu.Unlock()

	if waitCh != nil {
		rem := time.Until(deadline)
		if rem > 0 {
			timer := time.NewTimer(rem)
			select {
			case <-waitCh:
			case <-timer.C:
			}
			timer.Stop()
		}
	}

	if rem := time.Until(deadline); rem > 0 {
		s.WaitForRoutes(rem)
	}
}

// PostJSON sends a JSON POST request with Bearer auth, strict redirect rejection, and timeout.
func (s *Sender) PostJSON(targetURL string, payload any, overrideToken string, timeout time.Duration) ([]byte, error) {
	validated, err := ValidateCollectorURL(targetURL)
	if err != nil {
		return nil, err
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	if timeout < 50*time.Millisecond {
		timeout = 50 * time.Millisecond
	}
	if timeout > defaultTimeout {
		timeout = defaultTimeout
	}

	var respBody []byte
	var reqErr error
	RunGuarded(func() {
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, validated, bytes.NewReader(bodyBytes))
		if err != nil {
			reqErr = err
			return
		}
		req.Header.Set("Content-Type", "application/json")
		secret := strings.TrimSpace(overrideToken)
		if secret != "" {
			req.Header.Set("Authorization", "Bearer "+secret)
		}

		resp, err := s.client.Do(req)
		if err != nil {
			reqErr = err
			return
		}
		defer resp.Body.Close()

		data, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		respBody = data
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			reqErr = &HTTPStatusError{
				StatusCode: resp.StatusCode,
				Message:    fmt.Sprintf("unexpected redirect (%d)", resp.StatusCode),
			}
			return
		}
		if resp.StatusCode >= 400 {
			reqErr = &HTTPStatusError{
				StatusCode: resp.StatusCode,
				Message:    fmt.Sprintf("collector returned HTTP %d", resp.StatusCode),
			}
			return
		}
	})
	return respBody, reqErr
}

// Reset clears pending queue state and configuration (primarily for tests).
func (s *Sender) Reset() {
	s.mu.Lock()
	s.baseURL = ""
	s.token = ""
	s.environment = ""
	s.release = ""
	s.requestTimeout = defaultTimeout
	s.hitsUnsupported = false
	s.cryptoUnsupported = false
	for {
		select {
		case <-s.queue:
		default:
			goto drained
		}
	}
drained:
	s.pendingFindings = 0
	if s.idleCh != nil {
		close(s.idleCh)
		s.idleCh = nil
	}
	s.mu.Unlock()
}
