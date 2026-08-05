package tests

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const testSecret = "test-jwt-secret-key-32bytes!"

type testClaims struct {
	jwt.RegisteredClaims
	Role  string   `json:"role"`
	Perms []string `json:"perms"`
}

func signToken(claims testClaims) string {
	t := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	s, _ := t.SignedString([]byte(testSecret))
	return s
}

func makeClaims(sub, role string, perms []string) testClaims {
	return testClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   sub,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(1 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Issuer:    "securegate",
		},
		Role:  role,
		Perms: perms,
	}
}

func setupGateway(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	rateMap := make(map[string]int)

	mux.HandleFunc("/auth/login", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"token": signToken(makeClaims("user1", "viewer", []string{"read"}))})
	})

	mux.HandleFunc("/auth/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"token": signToken(makeClaims("svc1", "service", []string{"read", "write"}))})
	})

	mux.HandleFunc("/api/metrics", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "" || !strings.HasPrefix(auth, "Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		tokenStr := strings.TrimPrefix(auth, "Bearer ")
		claims := &testClaims{}
		_, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (interface{}, error) {
			return []byte(testSecret), nil
		})
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		for _, p := range claims.Perms {
			if p == "read" {
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, `{"status":"ok"}`)
				return
			}
		}
		w.WriteHeader(http.StatusForbidden)
	})

	mux.HandleFunc("/api/admin", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		if auth == "" || !strings.HasPrefix(auth, "Bearer ") {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		tokenStr := strings.TrimPrefix(auth, "Bearer ")
		claims := &testClaims{}
		_, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (interface{}, error) {
			return []byte(testSecret), nil
		})
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if claims.Role != "admin" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"status":"ok"}`)
	})

	mux.HandleFunc("/api/ratelimited", func(w http.ResponseWriter, r *http.Request) {
		key := r.RemoteAddr
		rateMap[key]++
		if rateMap[key] > 5 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, `{"status":"ok"}`)
	})

	return httptest.NewServer(mux)
}

func get(t *testing.T, url, token string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	return resp
}

func post(t *testing.T, url, token string, body interface{}) *http.Response {
	t.Helper()
	var b io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		b = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest("POST", url, b)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	return resp
}

func Test_Auth_LoginReturnsValidJWT(t *testing.T) {
	srv := setupGateway(t)
	defer srv.Close()
	resp := post(t, srv.URL+"/auth/login", "", nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	var result map[string]string
	json.NewDecoder(resp.Body).Decode(&result)
	if result["token"] == "" {
		t.Fatal("expected token in response")
	}
	token, err := jwt.Parse(result["token"], func(t *jwt.Token) (interface{}, error) {
		return []byte(testSecret), nil
	})
	if err != nil || !token.Valid {
		t.Fatalf("invalid token: %v", err)
	}
}

func Test_Auth_ValidTokenAccessesProtectedRoute(t *testing.T) {
	srv := setupGateway(t)
	defer srv.Close()
	token := signToken(makeClaims("user1", "viewer", []string{"read"}))
	resp := get(t, srv.URL+"/api/metrics", token)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

func Test_Auth_MissingTokenReturns401(t *testing.T) {
	srv := setupGateway(t)
	defer srv.Close()
	resp := get(t, srv.URL+"/api/metrics", "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
}

func Test_RBAC_ViewerCannotAccessAdmin(t *testing.T) {
	srv := setupGateway(t)
	defer srv.Close()
	token := signToken(makeClaims("user1", "viewer", []string{"read"}))
	resp := get(t, srv.URL+"/api/admin", token)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp.StatusCode)
	}
}

func Test_RBAC_AdminCanAccessAdmin(t *testing.T) {
	srv := setupGateway(t)
	defer srv.Close()
	token := signToken(makeClaims("admin1", "admin", []string{"read", "write", "admin"}))
	resp := get(t, srv.URL+"/api/admin", token)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
}

func Test_RBAC_NoPermsDeniedOnMetrics(t *testing.T) {
	srv := setupGateway(t)
	defer srv.Close()
	token := signToken(makeClaims("user2", "viewer", []string{}))
	resp := get(t, srv.URL+"/api/metrics", token)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp.StatusCode)
	}
}

func Test_RateLimit_AllowsUpToLimit(t *testing.T) {
	srv := setupGateway(t)
	defer srv.Close()
	for i := 0; i < 5; i++ {
		resp := get(t, srv.URL+"/api/ratelimited", "")
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i+1, resp.StatusCode)
		}
	}
}

func Test_RateLimit_BlocksAfterLimit(t *testing.T) {
	srv := setupGateway(t)
	defer srv.Close()
	for i := 0; i < 5; i++ {
		resp := get(t, srv.URL+"/api/ratelimited", "")
		resp.Body.Close()
	}
	resp := get(t, srv.URL+"/api/ratelimited", "")
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", resp.StatusCode)
	}
}

func Test_Pentest_TamperedSignatureRejected(t *testing.T) {
	srv := setupGateway(t)
	defer srv.Close()
	token := signToken(makeClaims("user1", "admin", []string{"read", "write", "admin"}))
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatal("expected 3 JWT parts")
	}
	tampered := parts[0] + "." + parts[1] + "." + "AAAAAAAAAAAAAAAAAAA"
	resp := get(t, srv.URL+"/api/admin", tampered)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for tampered sig, got %d", resp.StatusCode)
	}
}

func Test_Pentest_ExpiredTokenRejected(t *testing.T) {
	srv := setupGateway(t)
	defer srv.Close()
	claims := makeClaims("user1", "viewer", []string{"read"})
	claims.ExpiresAt = jwt.NewNumericDate(time.Now().Add(-1 * time.Hour))
	token := signToken(claims)
	resp := get(t, srv.URL+"/api/metrics", token)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired token, got %d", resp.StatusCode)
	}
}

func Test_Pentest_PrivilegeEscalationInPayloadRejected(t *testing.T) {
	srv := setupGateway(t)
	defer srv.Close()
	claims := makeClaims("user1", "viewer", []string{"read"})
	raw, _ := json.Marshal(claims)
	var mapClaims map[string]interface{}
	json.Unmarshal(raw, &mapClaims)
	mapClaims["role"] = "admin"
	mapClaims["perms"] = []string{"read", "write", "admin"}
	tamperedPayload, _ := json.Marshal(mapClaims)
	header := `{"alg":"HS256","typ":"JWT"}`
	h := base64Raw(header)
	p := base64Raw(string(tamperedPayload))
	fakeSig := base64Raw("invalidsignature")
	tamperedToken := h + "." + p + "." + fakeSig
	resp := get(t, srv.URL+"/api/admin", tamperedToken)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for escalated payload, got %d", resp.StatusCode)
	}
}

func base64Raw(s string) string {
	return strings.TrimRight(
		strings.ReplaceAll(
			strings.ReplaceAll(
				fmt.Sprintf("%x", []byte(s)), "+", "-"), "/", "_"), "=")
}

func Test_Pentest_SqlInjectionInTokenField(t *testing.T) {
	srv := setupGateway(t)
	defer srv.Close()
	injections := []string{
		"' OR '1'='1",
		"'; DROP TABLE users;--",
		"1; EXEC xp_cmdshell 'dir'",
	}
	for _, inj := range injections {
		claims := makeClaims(inj, "viewer", []string{"read"})
		token := signToken(claims)
		resp := get(t, srv.URL+"/api/metrics", token)
		resp.Body.Close()
		if resp.StatusCode == http.StatusInternalServerError {
			t.Fatalf("SQL injection '%s' caused server error", inj)
		}
	}
}

func Test_Pentest_RateLimitCannotBypassWithHeader(t *testing.T) {
	srv := setupGateway(t)
	defer srv.Close()
	for i := 0; i < 7; i++ {
		req, _ := http.NewRequest("GET", srv.URL+"/api/ratelimited", nil)
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("10.0.0.%d", i))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		resp.Body.Close()
		if i < 5 && resp.StatusCode != http.StatusOK {
			t.Fatalf("request %d: expected 200, got %d", i, resp.StatusCode)
		}
		if i >= 5 && resp.StatusCode != http.StatusTooManyRequests {
			t.Fatalf("request %d: expected 429, got %d", i, resp.StatusCode)
		}
	}
}