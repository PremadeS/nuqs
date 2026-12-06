// Live, allowlisted protocol-level verification steps for approved findings.

package redteam

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/nuqs-org/nuqs/internal/model"
)

const (
	liveStepTimeout  = 10 * time.Second
	maxLiveReplySize = 8192
	maxKeysListed    = 25
)

// LiveStepExecutor executes a small, strictly allowlisted set of live
// protocol-level verification steps after Go has verified plan submission,
// --allow-destructive, scan scope, and single-use human approval.
//
// Supported actions:
//   - "redis_inspect": connects to an in-scope Redis host:port and runs
//     INFO server, DBSIZE, and KEYS * (capped) to prove live unauthenticated access.
//   - "redis_canary": proves live write access with a reversible, self-cleaning
//     canary key (SET nuqs:poc:<ts> ... EX 60 -> GET -> DEL).
//   - "redis_command": runs a human-approved Redis command from req.Payload
//     against the in-scope Redis target.
type LiveStepExecutor struct {
	Timeout time.Duration
	Now     func() time.Time
}

// NewLiveStepExecutor returns a LiveStepExecutor with safe default timeouts.
func NewLiveStepExecutor() *LiveStepExecutor {
	return &LiveStepExecutor{Timeout: liveStepTimeout}
}

func (e *LiveStepExecutor) timeout() time.Duration {
	if e != nil && e.Timeout > 0 {
		return e.Timeout
	}
	return liveStepTimeout
}

func (e *LiveStepExecutor) now() time.Time {
	if e != nil && e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

// Execute dispatches one approved step to its allowlisted protocol handler.
func (e *LiveStepExecutor) Execute(ctx context.Context, req StepExecution) (StepResult, error) {
	action := strings.ToLower(strings.TrimSpace(req.Action))
	switch action {
	case "redis_inspect":
		return e.execRedisInspect(ctx, req)
	case "redis_canary":
		return e.execRedisCanary(ctx, req)
	case "redis_command":
		return e.execRedisCommand(ctx, req)
	default:
		return StepResult{}, fmt.Errorf("unsupported live step action %q (supported: redis_inspect, redis_canary, redis_command)", req.Action)
	}
}

func (e *LiveStepExecutor) dialTarget(ctx context.Context, target string) (net.Conn, *bufio.Reader, func(), error) {
	host, port, err := net.SplitHostPort(strings.TrimSpace(target))
	if err != nil || host == "" || port == "" {
		return nil, nil, nil, fmt.Errorf("target %q must be in host:port form (e.g. 127.0.0.1:16379)", target)
	}
	var d net.Dialer
	dialCtx, cancel := context.WithTimeout(ctx, e.timeout())
	defer cancel()

	conn, err := d.DialContext(dialCtx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("dial %s: %w", target, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(e.timeout()))
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	cleanup := func() {
		stop()
		_ = conn.Close()
	}
	return conn, bufio.NewReader(io.LimitReader(conn, maxLiveReplySize)), cleanup, nil
}

func (e *LiveStepExecutor) execRedisInspect(ctx context.Context, req StepExecution) (StepResult, error) {
	conn, r, cleanup, err := e.dialTarget(ctx, req.Target)
	if err != nil {
		return StepResult{}, err
	}
	defer cleanup()

	info, blocked, err := sendRedisCmd(conn, r, "INFO", "server")
	if err != nil {
		return StepResult{}, err
	}
	if blocked != "" {
		return redisBlockedResult(req, blocked, e.now()), nil
	}

	dbsize, blocked, err := sendRedisCmd(conn, r, "DBSIZE")
	if err != nil {
		return StepResult{}, err
	}
	if blocked != "" {
		return redisBlockedResult(req, blocked, e.now()), nil
	}

	keysRaw, blocked, err := sendRedisCmd(conn, r, "KEYS", "*")
	if err != nil {
		return StepResult{}, err
	}
	if blocked != "" {
		return redisBlockedResult(req, blocked, e.now()), nil
	}

	summary := fmt.Sprintf("Redis %s live inspection succeeded (unauthenticated): DBSIZE=%s", req.Target, dbsize)
	now := e.now()
	return StepResult{
		Response:   summary + "\n\n--- INFO server ---\n" + truncateText(info, 1500) + "\n\n--- KEYS * (capped) ---\n" + keysRaw,
		Outcome:    "confirmed",
		Confidence: model.Confirmed,
		Evidence: []model.Evidence{
			{Kind: "redis_info", Label: "INFO server", Content: truncateText(info, 2000), CapturedAt: now},
			{Kind: "redis_dbsize", Label: "DBSIZE", Content: dbsize, CapturedAt: now},
			{Kind: "redis_keys", Label: "KEYS *", Content: keysRaw, CapturedAt: now},
		},
	}, nil
}

func (e *LiveStepExecutor) execRedisCanary(ctx context.Context, req StepExecution) (StepResult, error) {
	conn, r, cleanup, err := e.dialTarget(ctx, req.Target)
	if err != nil {
		return StepResult{}, err
	}
	defer cleanup()

	now := e.now()
	key := fmt.Sprintf("nuqs:poc:%d", now.UnixNano())
	val := "verified-by-nuqs-mcp"

	setReply, blocked, err := sendRedisCmd(conn, r, "SET", key, val, "EX", "60")
	if err != nil {
		return StepResult{}, err
	}
	if blocked != "" {
		return redisBlockedResult(req, blocked, now), nil
	}

	getReply, blocked, err := sendRedisCmd(conn, r, "GET", key)
	if err != nil {
		return StepResult{}, err
	}
	if blocked != "" {
		return redisBlockedResult(req, blocked, now), nil
	}

	delReply, _, delErr := sendRedisCmd(conn, r, "DEL", key)
	if delErr != nil {
		delReply = "cleanup error: " + delErr.Error()
	}

	msg := fmt.Sprintf("Redis %s reversible write canary succeeded: SET %s -> %s; GET -> %q; DEL -> %s",
		req.Target, key, setReply, getReply, delReply)
	return StepResult{
		Response:   msg,
		Outcome:    "confirmed",
		Confidence: model.Confirmed,
		Evidence: []model.Evidence{
			{
				Kind:       "redis_canary",
				Label:      "SET/GET/DEL " + key,
				Content:    msg,
				CapturedAt: now,
			},
		},
	}, nil
}

func (e *LiveStepExecutor) execRedisCommand(ctx context.Context, req StepExecution) (StepResult, error) {
	args := strings.Fields(strings.TrimSpace(req.Payload))
	if len(args) == 0 {
		return StepResult{}, errors.New("payload is required for redis_command (e.g. 'INFO server', 'SET key val', 'GET key')")
	}

	conn, r, cleanup, err := e.dialTarget(ctx, req.Target)
	if err != nil {
		return StepResult{}, err
	}
	defer cleanup()

	reply, blocked, err := sendRedisCmd(conn, r, args...)
	if err != nil {
		return StepResult{}, err
	}
	now := e.now()
	if blocked != "" {
		return redisBlockedResult(req, blocked, now), nil
	}

	cmdText := strings.Join(args, " ")
	return StepResult{
		Response:   fmt.Sprintf("Redis %s (%s):\n%s", req.Target, cmdText, truncateText(reply, 2000)),
		Outcome:    "confirmed",
		Confidence: model.Confirmed,
		Evidence: []model.Evidence{
			{
				Kind:       "redis_command",
				Label:      cmdText,
				Content:    truncateText(reply, 2000),
				CapturedAt: now,
			},
		},
	}, nil
}

func redisBlockedResult(req StepExecution, reply string, now time.Time) StepResult {
	msg := fmt.Sprintf("Redis %s rejected unauthenticated step %q: %s", req.Target, req.Action, reply)
	return StepResult{
		Response:   msg,
		Outcome:    "blocked",
		Confidence: model.Confirmed,
		Evidence: []model.Evidence{
			{
				Kind:       "redis_blocked",
				Label:      req.Action,
				Content:    msg,
				CapturedAt: now,
			},
		},
	}
}

// sendRedisCmd encodes args as a RESP array and reads one RESP reply.
// If Redis returns an auth/protected-mode error, blockedMsg is non-empty.
func sendRedisCmd(w io.Writer, r *bufio.Reader, args ...string) (reply string, blockedMsg string, err error) {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return "", "", fmt.Errorf("write redis command: %w", err)
	}
	val, isErr, err := readRESP(r)
	if err != nil {
		return "", "", fmt.Errorf("read redis reply: %w", err)
	}
	if isErr {
		lower := strings.ToLower(val)
		if strings.HasPrefix(val, "NOAUTH") || strings.HasPrefix(val, "DENIED") ||
			strings.Contains(lower, "authentication required") || strings.Contains(lower, "protected mode") {
			return "", "-" + val, nil
		}
		return "", "", fmt.Errorf("redis error: -%s", val)
	}
	return val, "", nil
}

func readRESP(r *bufio.Reader) (string, bool, error) {
	line, err := r.ReadString('\n')
	if err != nil {
		return "", false, err
	}
	line = strings.TrimRight(line, "\r\n")
	if line == "" {
		return "", false, errors.New("empty RESP reply")
	}
	prefix := line[0]
	body := line[1:]
	switch prefix {
	case '+':
		return body, false, nil
	case '-':
		return body, true, nil
	case ':':
		return body, false, nil
	case '$':
		n, err := strconv.Atoi(body)
		if err != nil {
			return "", false, fmt.Errorf("invalid bulk length %q", body)
		}
		if n < 0 {
			return "(nil)", false, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", false, err
		}
		return string(buf[:n]), false, nil
	case '*':
		n, err := strconv.Atoi(body)
		if err != nil {
			return "", false, fmt.Errorf("invalid array length %q", body)
		}
		if n <= 0 {
			return "(empty array)", false, nil
		}
		var items []string
		for i := 0; i < n; i++ {
			elem, _, err := readRESP(r)
			if err != nil {
				return "", false, err
			}
			if i < maxKeysListed {
				items = append(items, elem)
			}
		}
		if n > maxKeysListed {
			items = append(items, fmt.Sprintf("... (%d more omitted)", n-maxKeysListed))
		}
		return strings.Join(items, "\n"), false, nil
	default:
		return line, false, nil
	}
}

func truncateText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n... (truncated)"
}
