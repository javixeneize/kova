package kova

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
)

var (
	contextType = reflect.TypeOf((*context.Context)(nil)).Elem()
	errorType   = reflect.TypeOf((*error)(nil)).Elem()
)

// LambdaHandler structurally matches github.com/aws/aws-lambda-go/lambda.Handler with zero
// third-party imports, allowing compile-time wrapping of lambda.StartHandler* directly.
type LambdaHandler interface {
	Invoke(ctx context.Context, payload []byte) ([]byte, error)
}

type wrappedLambdaHandler struct {
	inner LambdaHandler
}

// WrapLambdaHandler wraps a lambda.Handler implementation with Kova instrumentation.
func WrapLambdaHandler(h LambdaHandler) LambdaHandler {
	if h == nil {
		return nil
	}
	return &wrappedLambdaHandler{inner: h}
}

func (w *wrappedLambdaHandler) Invoke(ctx context.Context, payload []byte) ([]byte, error) {
	InitAgent()
	if !ActiveConfig().Enabled {
		return w.inner.Invoke(ctx, payload)
	}
	var parsed any
	if len(payload) > 0 {
		_ = json.Unmarshal(payload, &parsed)
	}
	rc, evInfo := buildLambdaRequestContext(parsed)
	if evInfo.isHTTP && !ActiveConfig().ShouldInspectPath(evInfo.path) {
		return w.inner.Invoke(ctx, payload)
	}
	scope := Enter(rc, true)
	defer scope.Close()

	wrappedCtx := WithRequestContext(ctx, rc)
	var (
		out []byte
		err error
	)
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				if e, ok := rec.(error); ok {
					if _, blocked := IsBlocked(e); blocked {
						if evInfo.isHTTP {
							out = marshalBlockedLambdaJSON(evInfo.method)
							err = nil
							return
						}
						err = e
						return
					}
				}
				panic(rec)
			}
		}()
		out, err = w.inner.Invoke(wrappedCtx, payload)
	}()

	if err != nil {
		if _, blocked := IsBlocked(err); blocked && evInfo.isHTTP {
			return marshalBlockedLambdaJSON(evInfo.method), nil
		}
		return out, err
	}
	if evInfo.isHTTP && len(out) > 0 {
		var respMap map[string]any
		if json.Unmarshal(out, &respMap) == nil && respMap != nil {
			if inspectLambdaHTTPResponse(rc, respMap, evInfo) {
				return marshalBlockedLambdaJSON(evInfo.method), nil
			}
		}
	}
	return out, nil
}

// WrapLambda instruments any AWS Lambda Go handler (`aws-lambda-go`) — either a handler function
// of any signature supported by `lambda.Start(...)` or an object implementing
// `Invoke(context.Context, []byte) ([]byte, error)`.
//
// Automatically parses API Gateway v1 (REST), API Gateway v2 (HTTP API & Function URLs), ALB,
// and non-HTTP Lambda events; binds RequestContext; inspects responses for XSS/open-redirect/cookies;
// returns HTTP 403 on RASP block; and performs deterministic freeze-safe Flush() before returning.
func WrapLambda(handler any) any {
	if handler == nil {
		return nil
	}
	if lh, ok := handler.(LambdaHandler); ok {
		return WrapLambdaHandler(lh)
	}
	rv := reflect.ValueOf(handler)
	if !rv.IsValid() || rv.Kind() != reflect.Func {
		return handler
	}
	fnType := rv.Type()
	numIn := fnType.NumIn()
	numOut := fnType.NumOut()

	hasCtx := numIn > 0 && fnType.In(0).Implements(contextType)
	eventArgIdx := -1
	if hasCtx && numIn > 1 {
		eventArgIdx = 1
	} else if !hasCtx && numIn > 0 {
		eventArgIdx = 0
	}

	wrapped := reflect.MakeFunc(fnType, func(args []reflect.Value) []reflect.Value {
		InitAgent()
		if !ActiveConfig().Enabled {
			return rv.Call(args)
		}

		var eventObj any
		if eventArgIdx >= 0 && eventArgIdx < len(args) {
			eventObj = args[eventArgIdx].Interface()
		}

		rc, evInfo := buildLambdaRequestContext(eventObj)
		if evInfo.isHTTP && !ActiveConfig().ShouldInspectPath(evInfo.path) {
			return rv.Call(args)
		}
		scope := Enter(rc, true)
		defer scope.Close()

		callArgs := make([]reflect.Value, len(args))
		copy(callArgs, args)
		if hasCtx {
			var baseCtx context.Context
			if !callArgs[0].IsNil() {
				baseCtx, _ = callArgs[0].Interface().(context.Context)
			}
			callArgs[0] = reflect.ValueOf(WithRequestContext(baseCtx, rc))
		}

		var results []reflect.Value
		var blockedErr error

		func() {
			defer func() {
				if rec := recover(); rec != nil {
					if e, ok := rec.(error); ok {
						if _, blocked := IsBlocked(e); blocked {
							blockedErr = e
							return
						}
					}
					panic(rec)
				}
			}()
			results = rv.Call(callArgs)
		}()

		if blockedErr != nil {
			return buildLambdaBlockedResults(fnType, evInfo, blockedErr)
		}

		// Check if the handler returned a *BlockedError as its error return value.
		if numOut > 0 && fnType.Out(numOut-1).Implements(errorType) {
			errVal := results[numOut-1]
			if !errVal.IsNil() {
				if e, ok := errVal.Interface().(error); ok {
					if _, blocked := IsBlocked(e); blocked {
						return buildLambdaBlockedResults(fnType, evInfo, e)
					}
				}
				return results
			}
		}

		// Inspect HTTP Lambda response struct/map if present.
		if evInfo.isHTTP && numOut > 0 {
			respIdx := 0
			if !fnType.Out(respIdx).Implements(errorType) {
				respObj := results[respIdx].Interface()
				if respMap := toJSONMap(respObj); respMap != nil {
					if inspectLambdaHTTPResponse(rc, respMap, evInfo) {
						return buildLambdaBlockedResults(fnType, evInfo, nil)
					}
				}
			}
		}
		return results
	})
	return wrapped.Interface()
}

type lambdaEventInfo struct {
	isHTTP  bool
	method  string
	path    string
	route   string
	ownHost string
	isHTTPS bool
}

func buildLambdaRequestContext(eventObj any) (*RequestContext, lambdaEventInfo) {
	evMap := toJSONMap(eventObj)
	info := lambdaEventInfo{
		method:  "INVOKE",
		path:    "/lambda",
		isHTTPS: true,
	}
	if evMap == nil {
		return NewRequestContext("aws-lambda", info.method, info.path, nil, nil), info
	}

	// Detect API Gateway v2 / Lambda Function URL (`version == "2.0"` or `requestContext.http`).
	if isAPIGWv2(evMap) {
		info.isHTTP = true
		info.method, info.path, info.route, info.ownHost, info.isHTTPS = parseAPIGWv2Meta(evMap)
		rc := NewRequestContext("aws-lambda", info.method, info.path,
			func() []Source { return extractLambdaHTTPSources(evMap, true) },
			func() string { return info.route },
		)
		return rc, info
	}

	// Detect API Gateway v1 (REST) or ALB (`httpMethod` + `path`).
	if isAPIGWv1OrALB(evMap) {
		info.isHTTP = true
		info.method, info.path, info.route, info.ownHost, info.isHTTPS = parseAPIGWv1OrALBMeta(evMap)
		rc := NewRequestContext("aws-lambda", info.method, info.path,
			func() []Source { return extractLambdaHTTPSources(evMap, false) },
			func() string { return info.route },
		)
		return rc, info
	}

	// Non-HTTP event (SQS, S3, EventBridge, DynamoDB, custom JSON).
	info.path = detectNonHTTPLambdaPath(evMap)
	rc := NewRequestContext("aws-lambda", info.method, info.path,
		func() []Source { return SourcesFromJSON(evMap) },
		func() string { return info.path },
	)
	return rc, info
}

func isAPIGWv2(m map[string]any) bool {
	if v, _ := m["version"].(string); v == "2.0" {
		return true
	}
	if rc, ok := m["requestContext"].(map[string]any); ok {
		if _, hasHTTP := rc["http"].(map[string]any); hasHTTP {
			return true
		}
	}
	return false
}

func isAPIGWv1OrALB(m map[string]any) bool {
	hm, _ := m["httpMethod"].(string)
	p, _ := m["path"].(string)
	return hm != "" && p != ""
}

func parseAPIGWv2Meta(m map[string]any) (method, path, route, ownHost string, isHTTPS bool) {
	method = http.MethodGet
	path = "/"
	isHTTPS = true

	if rp, _ := m["rawPath"].(string); rp != "" {
		path = rp
	}
	if rc, ok := m["requestContext"].(map[string]any); ok {
		if dn, _ := rc["domainName"].(string); dn != "" {
			ownHost = dn
		}
		if httpObj, ok := rc["http"].(map[string]any); ok {
			if hm, _ := httpObj["method"].(string); hm != "" {
				method = strings.ToUpper(hm)
			}
			if hp, _ := httpObj["path"].(string); hp != "" && path == "/" {
				path = hp
			}
		}
	}
	if rk, _ := m["routeKey"].(string); rk != "" && rk != "$default" {
		if _, rpath, ok := cutSpace(rk); ok && rpath != "" {
			route = rpath
		} else if strings.HasPrefix(rk, "/") {
			route = rk
		}
	}
	hdrs := extractLambdaHeaders(m)
	if h := hdrs.Get("Host"); h != "" {
		ownHost = h
	}
	if proto := hdrs.Get("X-Forwarded-Proto"); proto != "" {
		isHTTPS = strings.EqualFold(proto, "https")
	}
	return
}

func parseAPIGWv1OrALBMeta(m map[string]any) (method, path, route, ownHost string, isHTTPS bool) {
	method = strings.ToUpper(stringFromMap(m, "httpMethod"))
	if method == "" {
		method = http.MethodGet
	}
	path = stringFromMap(m, "path")
	if path == "" {
		path = "/"
	}
	if res := stringFromMap(m, "resource"); res != "" && !strings.Contains(res, "{proxy+}") {
		route = res
	}
	isHTTPS = true
	if rc, ok := m["requestContext"].(map[string]any); ok {
		if dn, _ := rc["domainName"].(string); dn != "" {
			ownHost = dn
		}
	}
	hdrs := extractLambdaHeaders(m)
	if h := hdrs.Get("Host"); h != "" {
		ownHost = h
	}
	if proto := hdrs.Get("X-Forwarded-Proto"); proto != "" {
		isHTTPS = strings.EqualFold(proto, "https")
	}
	return
}

func detectNonHTTPLambdaPath(m map[string]any) string {
	if recs, ok := m["Records"].([]any); ok && len(recs) > 0 {
		if first, ok := recs[0].(map[string]any); ok {
			if src := stringFromMap(first, "eventSource"); src != "" {
				return "/event/" + strings.TrimPrefix(src, "aws:")
			}
		}
	}
	if detailType := stringFromMap(m, "detail-type"); detailType != "" {
		return "/event/eventbridge"
	}
	return "/lambda"
}

func extractLambdaHeaders(m map[string]any) http.Header {
	h := make(http.Header)
	if single, ok := m["headers"].(map[string]any); ok {
		for k, v := range single {
			if s, ok := v.(string); ok && s != "" {
				h.Add(k, s)
			}
		}
	}
	if multi, ok := m["multiValueHeaders"].(map[string]any); ok {
		for k, raw := range multi {
			if arr, ok := raw.([]any); ok {
				for _, item := range arr {
					if s, ok := item.(string); ok && s != "" {
						h.Add(k, s)
					}
				}
			}
		}
	}
	return h
}

func extractLambdaHTTPSources(m map[string]any, isV2 bool) []Source {
	var out []Source

	// Query params (rawQueryString + queryStringParameters + multiValueQueryStringParameters).
	if rawQ := stringFromMap(m, "rawQueryString"); rawQ != "" {
		out = append(out, SourcesFromQuery(rawQ)...)
	} else {
		if qm, ok := m["queryStringParameters"].(map[string]any); ok {
			for k, v := range qm {
				if s, ok := v.(string); ok && s != "" {
					out = append(out, Source{Origin: "query", Name: k, Value: s})
				}
			}
		}
		if mqm, ok := m["multiValueQueryStringParameters"].(map[string]any); ok {
			for k, raw := range mqm {
				if arr, ok := raw.([]any); ok {
					for _, item := range arr {
						if s, ok := item.(string); ok && s != "" {
							out = append(out, Source{Origin: "query", Name: k, Value: s})
						}
					}
				}
			}
		}
	}

	// Path parameters.
	if pm, ok := m["pathParameters"].(map[string]any); ok {
		params := make(map[string]string, len(pm))
		for k, v := range pm {
			if s, ok := v.(string); ok && s != "" {
				params[k] = s
			}
		}
		out = append(out, SourcesFromParams(params)...)
	}

	// Headers & Cookie header.
	hdrs := extractLambdaHeaders(m)
	out = append(out, SourcesFromHeader(hdrs)...)

	// API Gateway v2 top-level `cookies: []string`.
	if isV2 {
		if cookies, ok := m["cookies"].([]any); ok {
			for _, item := range cookies {
				if s, ok := item.(string); ok && s != "" {
					out = append(out, SourcesFromCookieHeader(s)...)
				}
			}
		}
	}

	// Request body (base64 decoded if isBase64Encoded).
	if rawBody := stringFromMap(m, "body"); rawBody != "" {
		bodyBytes := []byte(rawBody)
		if b64, _ := m["isBase64Encoded"].(bool); b64 {
			if decoded, err := base64.StdEncoding.DecodeString(rawBody); err == nil {
				bodyBytes = decoded
			}
		}
		out = append(out, SourcesFromBody(bodyBytes, hdrs.Get("Content-Type"))...)
	}

	return out
}

func inspectLambdaHTTPResponse(rc *RequestContext, respMap map[string]any, info lambdaEventInfo) bool {
	status := http.StatusOK
	if sc, ok := respMap["statusCode"].(float64); ok && sc > 0 {
		status = int(sc)
	}
	hdrs := extractLambdaHeaders(respMap)
	if cookies, ok := respMap["cookies"].([]any); ok {
		for _, item := range cookies {
			if s, ok := item.(string); ok && s != "" {
				hdrs.Add("Set-Cookie", s)
			}
		}
	}
	var bodyBytes []byte
	if rawBody := stringFromMap(respMap, "body"); rawBody != "" {
		bodyBytes = []byte(rawBody)
		if b64, _ := respMap["isBase64Encoded"].(bool); b64 {
			if decoded, err := base64.StdEncoding.DecodeString(rawBody); err == nil {
				bodyBytes = decoded
			}
		}
	}
	return InspectResponse(rc, status, hdrs, bodyBytes, info.ownHost, info.isHTTPS, nil, true)
}

func buildLambdaBlockedResults(fnType reflect.Type, info lambdaEventInfo, blockedErr error) []reflect.Value {
	numOut := fnType.NumOut()
	results := make([]reflect.Value, numOut)
	for i := 0; i < numOut; i++ {
		results[i] = reflect.Zero(fnType.Out(i))
	}
	if numOut == 0 {
		return results
	}

	// For HTTP Lambda handlers with a non-error primary return value, build a clean HTTP 403 response.
	if info.isHTTP && !fnType.Out(0).Implements(errorType) {
		if respVal, ok := buildBlockedLambdaValue(fnType.Out(0), info.method); ok {
			results[0] = respVal
			return results
		}
	}

	// Otherwise return BlockedError in the error slot if present.
	if fnType.Out(numOut-1).Implements(errorType) && blockedErr != nil {
		results[numOut-1] = reflect.ValueOf(blockedErr)
	}
	return results
}

func buildBlockedLambdaValue(targetType reflect.Type, method string) (reflect.Value, bool) {
	raw := marshalBlockedLambdaJSON(method)
	isPtr := targetType.Kind() == reflect.Pointer
	baseType := targetType
	if isPtr {
		baseType = targetType.Elem()
	}

	if baseType.Kind() == reflect.Interface {
		var m map[string]any
		if json.Unmarshal(raw, &m) == nil {
			return reflect.ValueOf(m), true
		}
		return reflect.Value{}, false
	}

	dst := reflect.New(baseType)
	if err := json.Unmarshal(raw, dst.Interface()); err != nil {
		return reflect.Value{}, false
	}
	if isPtr {
		return dst, true
	}
	return dst.Elem(), true
}

func marshalBlockedLambdaJSON(method string) []byte {
	body := "Request blocked by Kova RASP.\n"
	if strings.EqualFold(method, http.MethodHead) {
		body = ""
	}
	payload := map[string]any{
		"statusCode": http.StatusForbidden,
		"headers": map[string]string{
			"Content-Type": "text/plain; charset=utf-8",
		},
		"body":            body,
		"isBase64Encoded": false,
	}
	b, _ := json.Marshal(payload)
	return b
}

func toJSONMap(v any) map[string]any {
	if v == nil {
		return nil
	}
	if m, ok := v.(map[string]any); ok {
		return m
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil
	}
	return out
}

func stringFromMap(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}
