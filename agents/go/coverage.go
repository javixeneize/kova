package kova

import (
	"strings"
	"sync"
	"time"
)

const (
	CoverageMaxKeys      = 1000
	CoverageMaxUnmatched = 200
	coverageInterval     = 10 * time.Second
)

type routeCoverage struct {
	mu            sync.Mutex
	counts        map[string]int
	unmatchedKeys map[string]struct{}
	tickerStop    chan struct{}
	tickerRunning bool
}

var defaultCoverage = &routeCoverage{
	counts:        make(map[string]int),
	unmatchedKeys: make(map[string]struct{}),
}

// RecordRouteHit increments the hit counter for the finished request's route.
func RecordRouteHit(rc *RequestContext) {
	cfg := ActiveConfig()
	if rc == nil || cfg.Collector == "" {
		return
	}
	matched := rc.IsMatchedRoute()
	method := strings.ToUpper(rc.Method)
	if method == "" {
		method = "GET"
	}
	path := rc.Path()
	if path == "" {
		path = "/"
	}
	key := method + "\x00" + path

	defaultCoverage.mu.Lock()
	if !cfg.FlushOnRequest {
		defaultCoverage.ensureTickerLocked()
	}
	if _, ok := defaultCoverage.counts[key]; ok {
		defaultCoverage.counts[key]++
	} else if matched {
		if len(defaultCoverage.counts) >= CoverageMaxKeys && len(defaultCoverage.unmatchedKeys) > 0 {
			for victim := range defaultCoverage.unmatchedKeys {
				delete(defaultCoverage.unmatchedKeys, victim)
				delete(defaultCoverage.counts, victim)
				break
			}
		}
		if len(defaultCoverage.counts) < CoverageMaxKeys {
			defaultCoverage.counts[key] = 1
		}
	} else if len(defaultCoverage.unmatchedKeys) < CoverageMaxUnmatched && len(defaultCoverage.counts) < CoverageMaxKeys {
		defaultCoverage.counts[key] = 1
		defaultCoverage.unmatchedKeys[key] = struct{}{}
	}
	defaultCoverage.mu.Unlock()
}

func (c *routeCoverage) ensureTickerLocked() {
	if c.tickerRunning {
		return
	}
	c.tickerRunning = true
	stop := make(chan struct{})
	c.tickerStop = stop
	go func() {
		ticker := time.NewTicker(coverageInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				ReportCoverage(defaultTimeout)
			case <-stop:
				return
			}
		}
	}()
}

// TakeCoverageHits atomically drains accumulated route hit counts.
func TakeCoverageHits() []HitEntry {
	defaultCoverage.mu.Lock()
	snapshot := defaultCoverage.counts
	defaultCoverage.counts = make(map[string]int)
	defaultCoverage.unmatchedKeys = make(map[string]struct{})
	defaultCoverage.mu.Unlock()

	if len(snapshot) == 0 {
		return nil
	}
	out := make([]HitEntry, 0, len(snapshot))
	for k, n := range snapshot {
		method, path, _ := strings.Cut(k, "\x00")
		out = append(out, HitEntry{Method: method, Path: path, Count: n})
	}
	return out
}

func putBackCoverageHits(hits []HitEntry) {
	defaultCoverage.mu.Lock()
	for _, h := range hits {
		key := h.Method + "\x00" + h.Path
		if _, ok := defaultCoverage.counts[key]; ok {
			defaultCoverage.counts[key] += h.Count
		} else if len(defaultCoverage.counts) < CoverageMaxKeys {
			defaultCoverage.counts[key] = h.Count
		}
	}
	defaultCoverage.mu.Unlock()
}

// ReportCoverage flushes accumulated route hits to the collector within timeout.
func ReportCoverage(timeout time.Duration) {
	hits := TakeCoverageHits()
	if len(hits) == 0 {
		return
	}
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	deadline := time.Now().Add(timeout)
	defaultSender.WaitForRoutes(time.Until(deadline))
	rem := time.Until(deadline)
	if rem <= 0 {
		putBackCoverageHits(hits)
		return
	}
	if err := defaultSender.PostHits(ServiceName(), hits, rem); err != nil {
		putBackCoverageHits(hits)
		logDebug("could not send request counts of %d route(s): %v", len(hits), err)
	}
}

func resetCoverage() {
	defaultCoverage.mu.Lock()
	if defaultCoverage.tickerRunning && defaultCoverage.tickerStop != nil {
		close(defaultCoverage.tickerStop)
		defaultCoverage.tickerStop = nil
		defaultCoverage.tickerRunning = false
	}
	defaultCoverage.counts = make(map[string]int)
	defaultCoverage.unmatchedKeys = make(map[string]struct{})
	defaultCoverage.mu.Unlock()
}
