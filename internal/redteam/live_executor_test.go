// Tests for the live, allowlisted protocol-level step executor.

package redteam

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// startFakeRedis starts an in-process minimal RESP server for testing LiveStepExecutor.
func startFakeRedis(t *testing.T, requireAuth bool) (addr string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	var mu sync.Mutex
	kv := map[string]string{"demo:session": "tok-123"}

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				r := bufio.NewReader(c)
				for {
					args, err := readTestRESPCommand(r)
					if err != nil {
						return
					}
					if len(args) == 0 {
						continue
					}
					if requireAuth {
						_, _ = io.WriteString(c, "-NOAUTH Authentication required.\r\n")
						continue
					}
					cmd := strings.ToUpper(args[0])
					switch cmd {
					case "PING":
						_, _ = io.WriteString(c, "+PONG\r\n")
					case "INFO":
						payload := "# Server\r\nredis_version:7.4.12\r\nos:Linux\r\n"
						_, _ = fmt.Fprintf(c, "$%d\r\n%s\r\n", len(payload), payload)
					case "DBSIZE":
						mu.Lock()
						n := len(kv)
						mu.Unlock()
						_, _ = fmt.Fprintf(c, ":%d\r\n", n)
					case "KEYS":
						mu.Lock()
						keys := make([]string, 0, len(kv))
						for k := range kv {
							keys = append(keys, k)
						}
						mu.Unlock()
						_, _ = fmt.Fprintf(c, "*%d\r\n", len(keys))
						for _, k := range keys {
							_, _ = fmt.Fprintf(c, "$%d\r\n%s\r\n", len(k), k)
						}
					case "SET":
						if len(args) >= 3 {
							mu.Lock()
							kv[args[1]] = args[2]
							mu.Unlock()
						}
						_, _ = io.WriteString(c, "+OK\r\n")
					case "GET":
						mu.Lock()
						v, ok := kv[args[1]]
						mu.Unlock()
						if !ok {
							_, _ = io.WriteString(c, "$-1\r\n")
						} else {
							_, _ = fmt.Fprintf(c, "$%d\r\n%s\r\n", len(v), v)
						}
					case "DEL":
						mu.Lock()
						deleted := 0
						for _, k := range args[1:] {
							if _, ok := kv[k]; ok {
								delete(kv, k)
								deleted++
							}
						}
						mu.Unlock()
						_, _ = fmt.Fprintf(c, ":%d\r\n", deleted)
					default:
						_, _ = fmt.Fprintf(c, "-ERR unknown command '%s'\r\n", cmd)
					}
				}
			}(conn)
		}
	}()

	return ln.Addr().String(), func() { _ = ln.Close() }
}

func readTestRESPCommand(r *bufio.Reader) ([]string, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimRight(line, "\r\n")
	if !strings.HasPrefix(line, "*") {
		return strings.Fields(line), nil
	}
	n, err := strconv.Atoi(line[1:])
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, n)
	for i := 0; i < n; i++ {
		lenLine, err := r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		lenLine = strings.TrimRight(lenLine, "\r\n")
		sz, err := strconv.Atoi(strings.TrimPrefix(lenLine, "$"))
		if err != nil {
			return nil, err
		}
		buf := make([]byte, sz+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return nil, err
		}
		args = append(args, string(buf[:sz]))
	}
	return args, nil
}

func TestLiveStepExecutor_RedisInspect(t *testing.T) {
	addr, stop := startFakeRedis(t, false)
	defer stop()

	exec := NewLiveStepExecutor()
	res, err := exec.Execute(context.Background(), StepExecution{
		Action: "redis_inspect",
		Target: addr,
	})
	if err != nil {
		t.Fatalf("Execute(redis_inspect): %v", err)
	}
	if res.Outcome != "confirmed" {
		t.Fatalf("outcome = %q, want confirmed", res.Outcome)
	}
	if !strings.Contains(res.Response, "redis_version:7.4.12") || !strings.Contains(res.Response, "demo:session") {
		t.Fatalf("unexpected response: %s", res.Response)
	}
	if len(res.Evidence) != 3 {
		t.Fatalf("evidence count = %d, want 3", len(res.Evidence))
	}
}

func TestLiveStepExecutor_RedisCanary(t *testing.T) {
	addr, stop := startFakeRedis(t, false)
	defer stop()

	exec := NewLiveStepExecutor()
	exec.Now = func() time.Time { return time.Unix(1700000000, 0).UTC() }
	res, err := exec.Execute(context.Background(), StepExecution{
		Action: "redis_canary",
		Target: addr,
	})
	if err != nil {
		t.Fatalf("Execute(redis_canary): %v", err)
	}
	if res.Outcome != "confirmed" {
		t.Fatalf("outcome = %q, want confirmed", res.Outcome)
	}
	if !strings.Contains(res.Response, "SET nuqs:poc:") || !strings.Contains(res.Response, "verified-by-nuqs-mcp") || !strings.Contains(res.Response, "DEL -> 1") {
		t.Fatalf("unexpected canary response: %s", res.Response)
	}
}

func TestLiveStepExecutor_RedisCommand(t *testing.T) {
	addr, stop := startFakeRedis(t, false)
	defer stop()

	exec := NewLiveStepExecutor()

	// Read command succeeds.
	res, err := exec.Execute(context.Background(), StepExecution{
		Action:  "redis_command",
		Target:  addr,
		Payload: "GET demo:session",
	})
	if err != nil {
		t.Fatalf("Execute(redis_command GET): %v", err)
	}
	if !strings.Contains(res.Response, "tok-123") {
		t.Fatalf("expected tok-123 in response, got: %s", res.Response)
	}

	// Write command succeeds once human-approved.
	res, err = exec.Execute(context.Background(), StepExecution{
		Action:  "redis_command",
		Target:  addr,
		Payload: "SET poc:key hello",
	})
	if err != nil {
		t.Fatalf("Execute(redis_command SET): %v", err)
	}
	if !strings.Contains(res.Response, "OK") {
		t.Fatalf("expected OK in response, got: %s", res.Response)
	}
}

func TestLiveStepExecutor_RedisNoAuthBlocked(t *testing.T) {
	addr, stop := startFakeRedis(t, true)
	defer stop()

	exec := NewLiveStepExecutor()
	res, err := exec.Execute(context.Background(), StepExecution{
		Action: "redis_canary",
		Target: addr,
	})
	if err != nil {
		t.Fatalf("Execute(redis_canary on auth redis): %v", err)
	}
	if res.Outcome != "blocked" {
		t.Fatalf("outcome = %q, want blocked", res.Outcome)
	}
	if !strings.Contains(res.Response, "-NOAUTH") {
		t.Fatalf("expected -NOAUTH in response, got: %s", res.Response)
	}
}
