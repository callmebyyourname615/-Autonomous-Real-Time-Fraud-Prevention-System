package sandbox

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5/pgxpool"
	"net/url"
	"time"
)

func PoolConfig(dsn, user string) (*pgxpool.Config, error) {
	endpoint, err := url.Parse(dsn)
	if err != nil || (endpoint.Scheme != "postgresql" && endpoint.Scheme != "postgres") ||
		endpoint.Hostname() != "127.0.0.1" || endpoint.User.Username() != user || endpoint.Path != "/fraud_sandbox" {
		return nil, errors.New("core database must be the loopback fraud_sandbox database with the designated runtime user")
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid core database configuration")
	}
	c := config.ConnConfig
	if c.Host != "127.0.0.1" || c.User != user || c.Database != "fraud_sandbox" {
		return nil, errors.New("core database connection override rejected")
	}
	for _, fallback := range c.Fallbacks {
		if fallback.Host != "127.0.0.1" {
			return nil, errors.New("core database fallback must use loopback")
		}
	}
	config.MaxConns = 16
	c.ConnectTimeout = 3 * time.Second
	c.RuntimeParams["timezone"] = "UTC"
	return config, nil
}

func RestrictedPool(config *pgxpool.Config, user, role string) (*pgxpool.Pool, error) {
	pool, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		return nil, errors.New("cannot initialize synthetic runtime database pool")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var permitted bool
	err = pool.QueryRow(ctx, `SELECT current_user=$1 AND session_user=$1
  AND pg_has_role(current_user,$2,'USAGE')
  AND NOT (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)
  AND NOT EXISTS (SELECT 1 FROM pg_roles other WHERE other.rolname<>$1
   AND other.rolname<>$2 AND pg_has_role(current_user,other.oid,'MEMBER'))
  FROM pg_roles WHERE rolname=current_user`, user, role).Scan(&permitted)
	if err != nil || !permitted {
		pool.Close()
		return nil, errors.New("runtime requires available separate restricted sandbox logins and current migrations")
	}
	return pool, nil
}
