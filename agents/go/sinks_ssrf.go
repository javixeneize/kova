package kova

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/javixeneize/kova/agents/go/detection"
)

const ssrfTaintedHostsNote = "ssrf_tainted_hosts"

type ssrfHostRecord struct {
	mu    sync.Mutex
	hosts map[string]Source
}

func recordSSRFTaintedHost(rc *RequestContext, host string, src Source) {
	if rc == nil || host == "" {
		return
	}
	h := strings.ToLower(strings.TrimRight(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if h == "" {
		return
	}
	var rec *ssrfHostRecord
	if existing, ok := rc.Note(ssrfTaintedHostsNote); ok {
		rec, _ = existing.(*ssrfHostRecord)
	}
	if rec == nil {
		rec = &ssrfHostRecord{hosts: make(map[string]Source)}
		rc.SetNote(ssrfTaintedHostsNote, rec)
	}
	rec.mu.Lock()
	rec.hosts[h] = src
	rec.mu.Unlock()
}

func lookupSSRFTaintedHost(rc *RequestContext, host string) (Source, bool) {
	if rc == nil || host == "" {
		return Source{}, false
	}
	existing, ok := rc.Note(ssrfTaintedHostsNote)
	if !ok {
		return Source{}, false
	}
	rec, ok := existing.(*ssrfHostRecord)
	if !ok || rec == nil {
		return Source{}, false
	}
	h := strings.ToLower(strings.TrimRight(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	rec.mu.Lock()
	src, found := rec.hosts[h]
	rec.mu.Unlock()
	return src, found
}

// AnalyzeFetchURL inspects an outbound server request URL for SSRF (CWE-918).
// Records user-controlled external hosts on rc so subsequent redirects or DNS-rebinding lookups
// to internal IPs are caught and blocked even if the initial URL looked external.
func AnalyzeFetchURL(rc *RequestContext, rawURL, sink string) *Finding {
	if rc == nil || rawURL == "" {
		return nil
	}
	if sink == "" {
		sink = "net/http.Client"
	}
	minLen := ActiveConfig().MinLength

	var bestVerdict string
	var bestSrc Source
	for _, src := range rc.Sources() {
		v := src.Value
		if len(v) < minLen && !detection.URLHasMeta(v) {
			continue
		}
		verdict := detection.ClassifyFetch(rawURL, v)
		if verdict != "" && detection.URLRank(verdict) > detection.URLRank(bestVerdict) {
			bestVerdict = verdict
			bestSrc = src
			if bestVerdict == detection.URLInternal {
				break
			}
		}
	}
	if bestVerdict == "" {
		return nil
	}

	if parsed, err := url.Parse(rawURL); err == nil && parsed.Hostname() != "" {
		recordSSRFTaintedHost(rc, parsed.Hostname(), bestSrc)
	}

	if bestVerdict == detection.URLInternal {
		return Emit(rc, "ssrf", 918, "exploit", "high",
			"Request input directed an outbound request to an internal address or non-HTTP scheme",
			sink, rawURL, bestSrc, DefaultEmitOptions())
	}
	return Emit(rc, "ssrf", 918, "vulnerable", "medium",
		"Request input chose the destination host of an outbound server request",
		sink, rawURL, bestSrc, DefaultEmitOptions())
}

// AnalyzeFetchRedirect inspects an HTTP redirect hop taken during a request whose original URL
// was influenced by untrusted input (e.g. external URL redirecting to http://169.254.169.254/).
func AnalyzeFetchRedirect(rc *RequestContext, initialURL, hopURL, sink string) *Finding {
	if rc == nil || hopURL == "" {
		return nil
	}
	if sink == "" {
		sink = "net/http.Client"
	}
	// Check whether the hop itself directly matches a source first.
	if f := AnalyzeFetchURL(rc, hopURL, sink); f != nil && f.Kind == "exploit" {
		return f
	}
	// Check whether the initial URL (or any previous hop) was controlled by request input.
	var originSrc Source
	originTainted := false
	if parsedInit, err := url.Parse(initialURL); err == nil && parsedInit.Hostname() != "" {
		if src, ok := lookupSSRFTaintedHost(rc, parsedInit.Hostname()); ok {
			originSrc = src
			originTainted = true
		}
	}
	if !originTainted && initialURL != "" {
		for _, src := range rc.Sources() {
			if detection.ClassifyFetch(initialURL, src.Value) != "" {
				originSrc = src
				originTainted = true
				break
			}
		}
	}
	if !originTainted {
		return nil
	}

	parsedHop, err := url.Parse(hopURL)
	if err != nil {
		return nil
	}
	scheme := strings.ToLower(parsedHop.Scheme)
	host := parsedHop.Hostname()
	if host != "" {
		recordSSRFTaintedHost(rc, host, originSrc)
	}
	if (scheme != "" && scheme != "http" && scheme != "https") || detection.IsInternalHost(host) {
		return Emit(rc, "ssrf", 918, "exploit", "high",
			"User-controlled outbound request redirected to an internal address or unsafe scheme",
			sink, hopURL, originSrc, DefaultEmitOptions())
	}
	return nil
}

// SSRFDialContext wraps a DialContext function to resolve DNS once, validate every resolved IP
// against loopback/private/link-local/CGNAT/IPv6-NAT64/6to4/Teredo ranges when the hostname was
// chosen by untrusted request input, and dial the validated IP directly (preventing DNS rebinding).
func SSRFDialContext(
	baseDial func(ctx context.Context, network, addr string) (net.Conn, error),
	lookupFn func(ctx context.Context, host string) ([]net.IPAddr, error),
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if baseDial == nil {
		d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
		baseDial = d.DialContext
	}
	if lookupFn == nil {
		lookupFn = net.DefaultResolver.LookupIPAddr
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !ActiveConfig().Enabled || Busy() {
			return baseDial(ctx, network, addr)
		}
		rc := FromContext(ctx)
		if rc == nil {
			return baseDial(ctx, network, addr)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return baseDial(ctx, network, addr)
		}
		src, tainted := lookupSSRFTaintedHost(rc, host)
		if !tainted {
			// Also check if a source directly matches the raw host in case the caller bypassed RoundTripper.
			for _, s := range rc.Sources() {
				if detection.ClassifyFetch("http://"+addr, s.Value) != "" {
					src = s
					tainted = true
					break
				}
			}
		}
		if !tainted {
			return baseDial(ctx, network, addr)
		}

		// Direct IP literal check.
		if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
			if detection.IsInternalIP(ip) {
				var finding *Finding
				RunGuarded(func() {
					finding = Emit(rc, "ssrf", 918, "exploit", "high",
						"User-controlled outbound connection targeted an internal IP address",
						"net.DialContext", addr, src, DefaultEmitOptions())
				})
				if finding != nil && finding.Blocked {
					return nil, NewBlockedError(finding)
				}
			}
			return baseDial(ctx, network, addr)
		}

		// Resolve DNS once and validate EVERY returned IP before dialing (prevents DNS rebinding!).
		var ips []net.IPAddr
		RunGuarded(func() {
			ips, err = lookupFn(ctx, host)
		})
		if err != nil || len(ips) == 0 {
			return baseDial(ctx, network, addr)
		}
		for _, ipAddr := range ips {
			if detection.IsInternalIP(ipAddr.IP) {
				var finding *Finding
				RunGuarded(func() {
					finding = Emit(rc, "ssrf", 918, "exploit", "high",
						"User-controlled hostname resolved to an internal IP address (DNS rebinding defense)",
						"net.DialContext", host+" -> "+ipAddr.IP.String(), src, DefaultEmitOptions())
				})
				if finding != nil && finding.Blocked {
					return nil, NewBlockedError(finding)
				}
			}
		}
		// Dial the validated IP directly so a second DNS lookup cannot rebind to an internal IP.
		return baseDial(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
	}
}

// SSRFRoundTripper wraps an http.RoundTripper to inspect outbound request URLs and prevent
// DNS-rebinding SSRF via DialContext.
type SSRFRoundTripper struct {
	Base http.RoundTripper
}

// RoundTrip implements http.RoundTripper.
func (rt *SSRFRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	base := rt.Base
	if base == nil {
		base = http.DefaultTransport
	}
	if req != nil && req.URL != nil && ActiveConfig().Enabled && !Busy() {
		rc := FromContext(req.Context())
		if rc != nil {
			var finding *Finding
			RunGuarded(func() {
				finding = AnalyzeFetchURL(rc, req.URL.String(), "net/http.Client")
			})
			if finding != nil && finding.Blocked {
				return nil, NewBlockedError(finding)
			}
			// Ensure DialContext receives the active RequestContext even when req.Context() didn't carry it.
			req = req.Clone(WithRequestContext(req.Context(), rc))
		}
	}
	return base.RoundTrip(req)
}

// WrapHTTPTransport wraps an http.RoundTripper with URL inspection and anti-DNS-rebinding DialContext.
func WrapHTTPTransport(rt http.RoundTripper) http.RoundTripper {
	if rt == nil {
		rt = http.DefaultTransport
	}
	if _, already := rt.(*SSRFRoundTripper); already {
		return rt
	}
	if tr, ok := rt.(*http.Transport); ok {
		cloned := tr.Clone()
		cloned.DialContext = SSRFDialContext(cloned.DialContext, nil)
		return &SSRFRoundTripper{Base: cloned}
	}
	return &SSRFRoundTripper{Base: rt}
}

// WrapHTTPClient instruments an *http.Client with URL inspection, CheckRedirect SSRF inspection,
// and anti-DNS-rebinding DialContext.
func WrapHTTPClient(c *http.Client) *http.Client {
	if c == nil {
		c = &http.Client{}
	}
	wrapped := *c
	wrapped.Transport = WrapHTTPTransport(c.Transport)
	origCheckRedirect := c.CheckRedirect
	wrapped.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req != nil && req.URL != nil && ActiveConfig().Enabled && !Busy() {
			rc := FromContext(req.Context())
			if rc != nil {
				initialURL := ""
				if len(via) > 0 && via[0].URL != nil {
					initialURL = via[0].URL.String()
				}
				var finding *Finding
				RunGuarded(func() {
					finding = AnalyzeFetchRedirect(rc, initialURL, req.URL.String(), "net/http.Client")
				})
				if finding != nil && finding.Blocked {
					return NewBlockedError(finding)
				}
			}
		}
		if origCheckRedirect != nil {
			return origCheckRedirect(req, via)
		}
		if len(via) >= 10 {
			return http.ErrUseLastResponse
		}
		return nil
	}
	return &wrapped
}

var (
	defaultTransportOnce sync.Once
	defaultSSRFClient    = WrapHTTPClient(&http.Client{})
)

// installDefaultSSRFTransport wraps http.DefaultTransport once at agent startup so standard
// http.Client{} calls automatically receive SSRF URL and DNS-rebinding protection.
func installDefaultSSRFTransport() {
	defaultTransportOnce.Do(func() {
		if _, ok := http.DefaultTransport.(*SSRFRoundTripper); !ok {
			http.DefaultTransport = WrapHTTPTransport(http.DefaultTransport)
		}
	})
}

// HookHTTPGet replaces http.Get in -toolexec instrumented packages.
func HookHTTPGet(targetURL string) (*http.Response, error) {
	return defaultSSRFClient.Get(targetURL)
}

// HookHTTPHead replaces http.Head in -toolexec instrumented packages.
func HookHTTPHead(targetURL string) (*http.Response, error) {
	return defaultSSRFClient.Head(targetURL)
}

// HookHTTPPost replaces http.Post in -toolexec instrumented packages.
func HookHTTPPost(targetURL, contentType string, body io.Reader) (*http.Response, error) {
	return defaultSSRFClient.Post(targetURL, contentType, body)
}

// HookHTTPPostForm replaces http.PostForm in -toolexec instrumented packages.
func HookHTTPPostForm(targetURL string, data url.Values) (*http.Response, error) {
	return defaultSSRFClient.PostForm(targetURL, data)
}
