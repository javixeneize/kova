// Kova Go + Gin demo app (WrapGin route discovery, :param extraction, response checks & RASP 403).
// Build with: kova-go build -o gin-demo .
// Self-drive: IAST_COLLECTOR=http://localhost:8800 ./gin-demo "GET /users/42" "GET /file?name=../../etc/passwd"
package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	kova "github.com/javixeneize/kova/agents/go"
)

func main() {
	kova.Start()
	defer kova.Shutdown()

	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(func(c *gin.Context) { kova.HandleGinContext(c) })

	uploadsDir, err := os.MkdirTemp("", "kova-gin-demo-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(uploadsDir)
	_ = os.WriteFile(filepath.Join(uploadsDir, "hello.txt"), []byte("hello from gin demo\n"), 0o644)

	r.GET("/users/:id", func(c *gin.Context) {
		id := c.Param("id")
		// Check SQL via direct CheckSQL helper (e.g. pgx / GORM Raw / sqlx pattern).
		if err := kova.CheckSQL(c.Request.Context(), "SELECT * FROM users WHERE id = '"+id+"'", "postgres", "gin.sql"); err != nil {
			panic(err)
		}
		c.JSON(http.StatusOK, gin.H{"id": id})
	})

	r.GET("/file", func(c *gin.Context) {
		name := c.Query("name")
		data, err := os.ReadFile(uploadsDir + "/" + name)
		if err != nil {
			if _, blocked := kova.IsBlocked(err); blocked {
				panic(err)
			}
			c.String(http.StatusNotFound, "file not found")
			return
		}
		c.Data(http.StatusOK, "text/plain", data)
	})

	r.GET("/ping", func(c *gin.Context) {
		host := c.Query("host")
		out, err := exec.Command("sh", "-c", "echo ping "+host).CombinedOutput()
		if err != nil {
			if _, blocked := kova.IsBlocked(err); blocked {
				panic(err)
			}
			c.String(http.StatusInternalServerError, err.Error())
			return
		}
		c.Data(http.StatusOK, "text/plain", out)
	})

	r.GET("/greet", func(c *gin.Context) {
		name := c.Query("name")
		c.Header("Content-Type", "text/html; charset=utf-8")
		c.String(http.StatusOK, "<html><body><h1>Hi %s</h1></body></html>", name)
	})

	r.GET("/redirect", func(c *gin.Context) {
		c.Redirect(http.StatusFound, c.Query("next"))
	})

	r.GET("/login", func(c *gin.Context) {
		c.SetCookie("gin_sid", "secret-gin-cookie", 3600, "/", "", false, false)
		c.String(http.StatusOK, "logged in")
	})

	r.GET("/health", func(c *gin.Context) {
		c.String(http.StatusOK, "ok")
	})

	// WrapGin automatically discovers all registered Gin routes (POST /api/routes), extracts :param
	// sources, inspects responses for XSS/redirects/cookies, and handles RASP 403 blocking.
	handler := kova.WrapGin(r)

	if len(os.Args) > 1 {
		addr := os.Getenv("APP_ADDR")
		if addr == "" {
			addr = "127.0.0.1:18924"
		}
		srv := &http.Server{Addr: addr, Handler: handler}
		go func() { _ = srv.ListenAndServe() }()
		waitGinServer(addr)
		client := &http.Client{
			Timeout: 3 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		for _, spec := range os.Args[1:] {
			method, path, ok := strings.Cut(spec, " ")
			if !ok {
				method = "GET"
				path = spec
			}
			req, _ := http.NewRequest(method, "http://"+addr+path, nil)
			resp, err := client.Do(req)
			if err != nil {
				fmt.Printf("%s -> ERR %v\n", spec, err)
				continue
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			fmt.Printf("%s -> %d %s\n", spec, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		_ = srv.Close()
		return
	}

	addr := os.Getenv("APP_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8081"
	}
	fmt.Printf("gin-demo listening on http://%s\n", addr)
	if err := http.ListenAndServe(addr, handler); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func waitGinServer(addr string) {
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + addr + "/health")
		if err == nil {
			_ = resp.Body.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
}
