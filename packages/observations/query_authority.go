package observations

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed query_scope.sql
var queryScopeSQL string

func queryScopeDigest() string {
	h := sha256.Sum256([]byte(queryScopeSQL))
	return hex.EncodeToString(h[:])
}

// QueryAuthority is supplied only by the trusted session service, never by an HTTP query/body/header.
type QueryAuthority struct {
	Subject         string    `json:"subject"`
	Organization    string    `json:"organization"`
	Members         []string  `json:"members"`
	Capabilities    []string  `json:"capabilities"`
	BindingRevision string    `json:"bindingRevision"`
	SessionID       string    `json:"sessionId"`
	ExpiresAt       time.Time `json:"expiresAt"`
	FieldPolicy     string    `json:"fieldPolicy"`
	IdentityMode    string    `json:"identityMode"`
	RequestID       string    `json:"requestId"`
}

var querySessionID = regexp.MustCompile(`^[0-9a-f]{64}$`)
var queryRequestID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func authorityBinding(c *Configuration, a *QueryAuthority) string {
	value := *a
	value.RequestID = ""
	b, _ := json.Marshal(struct {
		Configuration string
		Authority     QueryAuthority
	}{c.id, value})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func cursorBinding(c *Configuration, q queryContext) string {
	if q.cursorBinding != "" {
		return q.cursorBinding
	}
	return c.id
}

// QueryCoreScoped intersects an explicit verified user binding with the original service/source authority inside SQL.
// Real identity-provider integration is deliberately unavailable until its issuer/binding/field-policy inputs exist.
func QueryCoreScoped(ctx context.Context, pool *pgxpool.Pool, c *Configuration, q CoreQuery, a QueryAuthority) (CoreQueryResponse, error) {
	base := CoreQueryResponse{Contract: CoreQueryContract, RequestID: a.RequestID}
	if c == nil || c.Mode != "SYNTHETIC" || (os.Getenv("LMPS_ENV") != "local" && os.Getenv("LMPS_ENV") != "ci") ||
		a.IdentityMode != "LOCAL_MTLS_SYNTHETIC" || !strings.HasPrefix(a.Subject, "SIM-") || !validText(a.Subject, 120) ||
		!strings.HasPrefix(a.Organization, "SIM-") || !validText(a.Organization, 120) || !validText(a.BindingRevision, 128) ||
		!querySessionID.MatchString(a.SessionID) || !queryRequestID.MatchString(a.RequestID) ||
		a.FieldPolicy != "BOTH_MEMBERS_IN_USER_SCOPE_MASKED" || !a.ExpiresAt.After(time.Now()) || a.ExpiresAt.After(time.Now().Add(time.Hour)) ||
		len(a.Members) < 1 || len(a.Members) > 100 || len(a.Capabilities) < 1 || len(a.Capabilities) > 4 {
		return queryFailure(base, failure("CORE_QUERY_NOT_AUTHORIZED"))
	}
	a.Members = append([]string{}, a.Members...)
	a.Capabilities = append([]string{}, a.Capabilities...)
	sort.Strings(a.Members)
	sort.Strings(a.Capabilities)
	for i, v := range a.Members {
		if !validText(v, 1024) || (i > 0 && v == a.Members[i-1]) {
			return queryFailure(base, failure("CORE_QUERY_NOT_AUTHORIZED"))
		}
	}
	cap := map[string]string{"transactions": "transactions.read", "transaction": "transactions.read", "overview": "overview.read", "health": "health.read", "capabilities": "capabilities.read"}[q.Resource]
	allowed := false
	for i, v := range a.Capabilities {
		if (v != "transactions.read" && v != "overview.read" && v != "health.read" && v != "capabilities.read") || (i > 0 && v == a.Capabilities[i-1]) {
			return queryFailure(base, failure("CORE_QUERY_NOT_AUTHORIZED"))
		}
		if v == cap {
			allowed = true
		}
	}
	if !allowed {
		return queryFailure(base, failure("CORE_QUERY_NOT_AUTHORIZED"))
	}
	if q.Member != "" {
		found := false
		for _, v := range a.Members {
			if v == q.Member {
				found = true
			}
		}
		if !found {
			return queryFailure(base, failure("CORE_QUERY_NOT_AUTHORIZED"))
		}
	}
	r, err := queryCore(ctx, pool, c, q, &a)
	r.RequestID = a.RequestID
	if q.Resource == "capabilities" && err == nil {
		if data, ok := r.Data.(map[string]any); ok {
			data["effectiveUserCapabilities"] = data["effectiveServiceCapabilities"]
			delete(data, "effectiveServiceCapabilities")
			data["identityIntegration"] = "BLOCKED_REAL_IDP_UNAVAILABLE"
		}
	}
	return r, err
}

func executePortalQuery(ctx context.Context, c *Configuration) error {
	role := os.Getenv("LMPS_OBSERVATION_QUERY_ROLE")
	if !loginPattern.MatchString(role) || role == c.Consumer || os.Getenv("LMPS_OBSERVATION_ADMIN_DATABASE_URL") != "" || os.Getenv("LMPS_OBSERVATION_DATABASE_URL") != "" {
		return failure("CORE_QUERY_NOT_AUTHORIZED")
	}
	type input struct {
		data []byte
		err  error
	}
	read := make(chan input, 1)
	go func() { data, err := io.ReadAll(io.LimitReader(os.Stdin, 65537)); read <- input{data, err} }()
	var value input
	inputCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	defer stop()
	select {
	case value = <-read:
	case <-inputCtx.Done():
		return failure("CORE_QUERY_INVALID")
	}
	var envelope struct {
		Query     json.RawMessage `json:"query"`
		Authority json.RawMessage `json:"authority"`
	}
	var q CoreQuery
	var a QueryAuthority
	if value.err != nil || len(value.data) > 65536 || decodeClosed(value.data, &envelope, true) != nil || decodeClosed(envelope.Query, &q, false) != nil || decodeClosed(envelope.Authority, &a, true) != nil {
		return failure("CORE_QUERY_INVALID")
	}
	startup, cancel := context.WithTimeout(ctx, 6*time.Second)
	pool, err := openNamedPool(startup, c, false, "LMPS_OBSERVATION_QUERY_DATABASE_URL", role)
	cancel()
	if err != nil {
		r, safe := queryFailure(CoreQueryResponse{Contract: CoreQueryContract, RequestID: a.RequestID}, err)
		_ = json.NewEncoder(os.Stdout).Encode(r)
		return safe
	}
	defer pool.Close()
	r, err := QueryCoreScoped(ctx, pool, c, q, a)
	if json.NewEncoder(os.Stdout).Encode(r) != nil {
		return failure("CORE_QUERY_OUTPUT_UNAVAILABLE")
	}
	return err
}
