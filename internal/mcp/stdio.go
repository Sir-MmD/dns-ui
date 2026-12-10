package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// RunStdioBridge reads newline-delimited JSON-RPC messages from in, forwards them to an
// authenticated MCP Streamable HTTP endpoint, and writes responses to out.
func RunStdioBridge(ctx context.Context, endpointURL, token string, insecure bool, in io.Reader, out io.Writer) error {
	endpointURL = strings.TrimSpace(endpointURL)
	if endpointURL == "" {
		return errors.New("MCP endpoint URL is required")
	}
	client := &http.Client{Timeout: 60 * time.Second}
	if insecure {
		client.Transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}
	}

	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	var sessionID string

	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewReader(line))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		if sessionID != "" {
			req.Header.Set("Mcp-Session-Id", sessionID)
		}
		resp, err := client.Do(req)
		if err != nil {
			writeBridgeError(out, line, err.Error())
			continue
		}
		if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
			sessionID = sid
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if rerr != nil {
			writeBridgeError(out, line, rerr.Error())
			continue
		}
		if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusNoContent {
			continue
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			msg := strings.TrimSpace(string(body))
			if msg == "" {
				msg = resp.Status
			}
			writeBridgeError(out, line, fmt.Sprintf("HTTP %d: %s", resp.StatusCode, msg))
			continue
		}
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) == 0 {
			continue
		}
		var compact bytes.Buffer
		if json.Compact(&compact, trimmed) == nil {
			_, _ = out.Write(append(compact.Bytes(), '\n'))
		} else {
			_, _ = out.Write(append(trimmed, '\n'))
		}
	}
	return sc.Err()
}

func writeBridgeError(out io.Writer, reqLine []byte, msg string) {
	var r struct {
		ID json.RawMessage `json:"id"`
	}
	_ = json.Unmarshal(reqLine, &r)
	if len(r.ID) == 0 || string(r.ID) == "null" {
		return
	}
	b, _ := json.Marshal(Response{
		JSONRPC: "2.0",
		ID:      r.ID,
		Error:   &RPCError{Code: CodeInternalError, Message: msg},
	})
	_, _ = out.Write(append(b, '\n'))
}
