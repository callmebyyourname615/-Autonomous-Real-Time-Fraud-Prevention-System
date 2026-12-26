package observations

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// RedisHotState is a tiny, zero-dependency, fail-open RESP2 client for Phase 2.3 Shared Hot State.
// It persists entity risk scores and alert cooldowns to fraud-redis (:6379) so shadow-worker survives
// restarts without duplicate alert bursts and shares live risk scores with Portal/API.
// Every operation uses a strict 40ms timeout and automatic 30s backoff so Redis can never stall scoring.
type RedisHotState struct {
	addr         string
	password     string
	conn         net.Conn
	br           *bufio.Reader
	backoffUntil time.Time
}

type RedisEntityRisk struct {
	Score        int      `json:"score"`
	AnomalyScore int      `json:"anomalyScore"`
	MatchedRules []string `json:"matchedRules,omitempty"`
	UpdatedAtUtc string   `json:"updatedAtUtc"`
}

func NewRedisHotStateFromEnv() *RedisHotState {
	addr := strings.TrimSpace(os.Getenv("LMPS_REDIS_ADDR"))
	if addr == "" {
		return nil
	}
	return NewRedisHotState(addr, strings.TrimSpace(os.Getenv("LMPS_REDIS_PASSWORD")))
}

func NewRedisHotState(addr, password string) *RedisHotState {
	if strings.TrimSpace(addr) == "" {
		return nil
	}
	return &RedisHotState{addr: strings.TrimSpace(addr), password: password}
}

func (r *RedisHotState) Close() {
	if r == nil {
		return
	}
	if r.conn != nil {
		_ = r.conn.Close()
		r.conn = nil
		r.br = nil
	}
}

func (r *RedisHotState) ensureConn() bool {
	if r == nil {
		return false
	}
	if r.conn != nil {
		return true
	}
	if time.Now().Before(r.backoffUntil) {
		return false
	}
	c, err := net.DialTimeout("tcp", r.addr, 40*time.Millisecond)
	if err != nil {
		r.backoffUntil = time.Now().Add(30 * time.Second)
		return false
	}
	r.conn = c
	r.br = bufio.NewReaderSize(c, 4096)
	if r.password != "" {
		if _, err := r.doCmd("AUTH", r.password); err != nil {
			r.dropConn()
			return false
		}
	}
	return true
}

func (r *RedisHotState) dropConn() {
	if r.conn != nil {
		_ = r.conn.Close()
		r.conn = nil
		r.br = nil
	}
	r.backoffUntil = time.Now().Add(30 * time.Second)
}

func (r *RedisHotState) doCmd(args ...string) (string, error) {
	if r.conn == nil {
		return "", fmt.Errorf("not connected")
	}
	_ = r.conn.SetDeadline(time.Now().Add(40 * time.Millisecond))
	var b strings.Builder
	b.WriteString(fmt.Sprintf("*%d\r\n", len(args)))
	for _, a := range args {
		b.WriteString(fmt.Sprintf("$%d\r\n%s\r\n", len(a), a))
	}
	if _, err := r.conn.Write([]byte(b.String())); err != nil {
		r.dropConn()
		return "", err
	}
	line, err := r.br.ReadString('\n')
	if err != nil {
		r.dropConn()
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	if len(line) == 0 {
		r.dropConn()
		return "", fmt.Errorf("empty resp")
	}
	switch line[0] {
	case '+', ':':
		return line[1:], nil
	case '-':
		return "", fmt.Errorf("redis error")
	case '$':
		n, perr := strconv.Atoi(line[1:])
		if perr != nil || n < 0 {
			return "", nil
		}
		buf := make([]byte, n+2)
		read := 0
		for read < len(buf) {
			k, rerr := r.br.Read(buf[read:])
			if rerr != nil {
				r.dropConn()
				return "", rerr
			}
			read += k
		}
		return string(buf[:n]), nil
	default:
		return line, nil
	}
}

func (r *RedisHotState) Ping() bool {
	if !r.ensureConn() {
		return false
	}
	res, err := r.doCmd("PING")
	return err == nil && strings.EqualFold(res, "PONG")
}

// SetEntityRisk stores a Zero-PII 12-char entity hash risk summary in Redis with 1-hour TTL.
func (r *RedisHotState) SetEntityRisk(entityHash string, score, anomalyScore int, rules []string) {
	if !r.ensureConn() || len(entityHash) < 12 {
		return
	}
	payload, err := json.Marshal(RedisEntityRisk{
		Score:        score,
		AnomalyScore: anomalyScore,
		MatchedRules: rules,
		UpdatedAtUtc: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return
	}
	_, _ = r.doCmd("SET", "lmps:risk:"+strings.ToLower(entityHash[:12]), string(payload), "EX", "3600")
}

// GetEntityRisk retrieves the cached Zero-PII risk summary for a 12-char entity hash prefix.
func (r *RedisHotState) GetEntityRisk(entityHash string) (RedisEntityRisk, bool) {
	var out RedisEntityRisk
	if !r.ensureConn() || len(entityHash) < 12 {
		return out, false
	}
	raw, err := r.doCmd("GET", "lmps:risk:"+strings.ToLower(entityHash[:12]))
	if err != nil || raw == "" {
		return out, false
	}
	if json.Unmarshal([]byte(raw), &out) != nil {
		return out, false
	}
	return out, true
}

// HasActiveCooldown checks Redis to prevent duplicate alert bursts across shadow-worker restarts.
func (r *RedisHotState) HasActiveCooldown(key string, nowEpoch int64, cooldownSec int64) bool {
	if !r.ensureConn() || key == "" || cooldownSec <= 0 {
		return false
	}
	raw, err := r.doCmd("GET", "lmps:cd:"+key)
	if err != nil || raw == "" {
		return false
	}
	prev, perr := strconv.ParseInt(raw, 10, 64)
	return perr == nil && (nowEpoch-prev) < cooldownSec
}

// RecordCooldown persists an alert cooldown timestamp in Redis with TTL matching cooldownSec.
func (r *RedisHotState) RecordCooldown(key string, nowEpoch int64, cooldownSec int64) {
	if !r.ensureConn() || key == "" || cooldownSec <= 0 {
		return
	}
	_, _ = r.doCmd("SET", "lmps:cd:"+key, strconv.FormatInt(nowEpoch, 10), "EX", strconv.FormatInt(cooldownSec, 10))
}
