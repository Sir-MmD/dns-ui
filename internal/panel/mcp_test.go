package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMCPNeedsAnAPIToken(t *testing.T) {
	w := testWeb(t)
	if err := w.p.DB.SetAdmin("admin", "12345678"); err != nil {
		t.Fatalf("admin: %v", err)
	}
	_, secret, err := w.p.DB.NewToken("agent", 0)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`

	call := func(auth string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(body))
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		rw := httptest.NewRecorder()
		w.mcpHTTP(rw, r)
		return rw
	}

	if rw := call(""); rw.Code != http.StatusUnauthorized {
		t.Fatalf("without a token: %d", rw.Code)
	}
	if rw := call("Bearer nope"); rw.Code != http.StatusUnauthorized {
		t.Fatalf("with a wrong token: %d", rw.Code)
	}
	rw := call("Bearer " + secret)
	if rw.Code != http.StatusOK {
		t.Fatalf("with a token: %d, %s", rw.Code, rw.Body.String())
	}
	var v struct {
		Result struct {
			ServerInfo struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
			Tools struct {
				Tools []any `json:"tools"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &v); err != nil {
		t.Fatalf("answer: %v: %s", err, rw.Body.String())
	}
	if v.Result.ServerInfo.Name != "dns-ui" {
		t.Fatalf("server %q", v.Result.ServerInfo.Name)
	}
}
