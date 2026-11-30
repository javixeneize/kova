// AWS Lambda Go (`provided.al2023`) demo using Kova's zero-dependency WrapLambda adapter.
// Cross-compile for AWS Lambda:
//   GOOS=linux GOARCH=amd64 CGO_ENABLED=0 kova-go build -o bootstrap .
// Local self-test:
//   IAST_COLLECTOR=http://localhost:8800 IAST_MODE=block kova-go run . --selftest
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	kova "github.com/javixeneize/kova/agents/go"
)

// API Gateway HTTP API (v2) / Function URL compatible event & response structs.
type APIGWv2Event struct {
	Version        string            `json:"version"`
	RouteKey       string            `json:"routeKey"`
	RawPath        string            `json:"rawPath"`
	RawQueryString string            `json:"rawQueryString"`
	Headers        map[string]string `json:"headers,omitempty"`
	QueryParams    map[string]string `json:"queryStringParameters,omitempty"`
	PathParams     map[string]string `json:"pathParameters,omitempty"`
	RequestContext map[string]any    `json:"requestContext,omitempty"`
}

type APIGWv2Response struct {
	StatusCode int               `json:"statusCode"`
	Headers    map[string]string `json:"headers,omitempty"`
	Cookies    []string          `json:"cookies,omitempty"`
	Body       string            `json:"body"`
}

func handleRequest(ctx context.Context, ev APIGWv2Event) (APIGWv2Response, error) {
	switch ev.RawPath {
	case "/file":
		baseDir := os.TempDir()
		name := ev.QueryParams["name"]
		data, err := os.ReadFile(baseDir + "/" + name)
		if err != nil {
			if _, blocked := kova.IsBlocked(err); blocked {
				return APIGWv2Response{}, err
			}
			return APIGWv2Response{StatusCode: http.StatusNotFound, Body: "not found"}, nil
		}
		return APIGWv2Response{StatusCode: http.StatusOK, Body: string(data)}, nil

	case "/ping":
		host := ev.QueryParams["host"]
		cmd := exec.Command("sh", "-c", "echo "+host)
		out, err := cmd.CombinedOutput()
		if err != nil {
			if _, blocked := kova.IsBlocked(err); blocked {
				return APIGWv2Response{}, err
			}
			return APIGWv2Response{StatusCode: http.StatusInternalServerError, Body: err.Error()}, nil
		}
		return APIGWv2Response{StatusCode: http.StatusOK, Body: string(out)}, nil

	case "/greet":
		name := ev.QueryParams["name"]
		return APIGWv2Response{
			StatusCode: http.StatusOK,
			Headers:    map[string]string{"Content-Type": "text/html; charset=utf-8"},
			Cookies:    []string{"sid=demo-lambda-cookie; Path=/"},
			Body:       "<html><body>Hello " + name + "</body></html>",
		}, nil

	case "/redirect":
		return APIGWv2Response{
			StatusCode: http.StatusFound,
			Headers:    map[string]string{"Location": ev.QueryParams["next"]},
		}, nil
	}

	return APIGWv2Response{StatusCode: http.StatusOK, Body: "lambda-ok"}, nil
}

func main() {
	kova.Start()
	wrapped := kova.WrapLambda(handleRequest).(func(context.Context, APIGWv2Event) (APIGWv2Response, error))

	if len(os.Args) > 1 && os.Args[1] == "--selftest" {
		_ = os.WriteFile(filepath.Join(os.TempDir(), "kova-lambda-hello.txt"), []byte("hello-lambda"), 0o644)
		events := []APIGWv2Event{
			{
				Version: "2.0", RouteKey: "GET /file", RawPath: "/file",
				RawQueryString: "name=kova-lambda-hello.txt",
				QueryParams:    map[string]string{"name": "kova-lambda-hello.txt"},
				RequestContext: map[string]any{"http": map[string]any{"method": "GET", "path": "/file"}},
			},
			{
				Version: "2.0", RouteKey: "GET /file", RawPath: "/file",
				RawQueryString: "name=../../etc/passwd",
				QueryParams:    map[string]string{"name": "../../etc/passwd"},
				RequestContext: map[string]any{"http": map[string]any{"method": "GET", "path": "/file"}},
			},
			{
				Version: "2.0", RouteKey: "GET /ping", RawPath: "/ping",
				RawQueryString: "host=localhost%3B+id",
				QueryParams:    map[string]string{"host": "localhost; id"},
				RequestContext: map[string]any{"http": map[string]any{"method": "GET", "path": "/ping"}},
			},
			{
				Version: "2.0", RouteKey: "GET /greet", RawPath: "/greet",
				RawQueryString: "name=%3Cscript%3Ealert(1)%3C/script%3E",
				QueryParams:    map[string]string{"name": "<script>alert(1)</script>"},
				RequestContext: map[string]any{"http": map[string]any{"method": "GET", "path": "/greet"}},
			},
			{
				Version: "2.0", RouteKey: "GET /redirect", RawPath: "/redirect",
				RawQueryString: "next=https://evil.example/phish",
				Headers:        map[string]string{"host": "api.example.com"},
				QueryParams:    map[string]string{"next": "https://evil.example/phish"},
				RequestContext: map[string]any{"http": map[string]any{"method": "GET", "path": "/redirect"}},
			},
		}
		for _, ev := range events {
			resp, err := wrapped(context.Background(), ev)
			if err != nil {
				fmt.Printf("%s -> ERR %v\n", ev.RouteKey, err)
				continue
			}
			raw, _ := json.Marshal(resp)
			fmt.Printf("%s (%s) -> %d %s\n", ev.RouteKey, strings.TrimSpace(ev.RawQueryString), resp.StatusCode, string(raw))
		}
		kova.Shutdown()
		return
	}

	fmt.Println("Run with --selftest for local invocation or wire wrapped into github.com/aws/aws-lambda-go/lambda.Start(handleRequest)")
}
