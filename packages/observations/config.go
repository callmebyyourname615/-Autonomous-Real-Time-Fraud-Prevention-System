package observations

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

var namePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,31}$`)
var loginPattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)
var ErrConfiguration = errors.New("INVALID_OBSERVATION_CONFIGURATION")

type KeyFile struct {
	Version string `json:"version"`
	File    string `json:"file"`
	secret  []byte
}

func (k *KeyFile) UnmarshalJSON(data []byte) error {
	type plain KeyFile
	var p plain
	if decodeClosed(data, &p, true) != nil {
		return ErrConfiguration
	}
	*k = KeyFile(p)
	return nil
}

type Configuration struct {
	Mode          string    `json:"mode"`
	Database      string    `json:"database"`
	Consumer      string    `json:"consumer"`
	Members       []string  `json:"members"`
	ExpiresAt     time.Time `json:"expiresAt"`
	TokenContract string    `json:"tokenContract"`
	Keys          []KeyFile `json:"keys"`
	id            string
	fingerprints  map[string]string
}

func privateFile(path string, limit int64) ([]byte, error) {
	if runtime.GOOS == "windows" {
		return nil, ErrConfiguration
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return nil, ErrConfiguration
	}
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode().Perm()&0077 != 0 || before.Size() > limit {
		return nil, ErrConfiguration
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, ErrConfiguration
	}
	defer f.Close()
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		return nil, ErrConfiguration
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, ErrConfiguration
	}
	return data, nil
}

func Load(path string) (*Configuration, error) {
	data, err := privateFile(path, 65536)
	if err != nil {
		return nil, err
	}
	c := new(Configuration)
	// shortcut: retain up to eight token versions; retire keys only through a reviewed identity migration.
	if decodeClosed(data, c, true) != nil || !loginPattern.MatchString(c.Consumer) || c.TokenContract != TokenContract ||
		len(c.Members) < 1 || len(c.Members) > 100 || len(c.Keys) < 1 || len(c.Keys) > 8 || !c.ExpiresAt.After(time.Now()) {
		return nil, ErrConfiguration
	}
	env := os.Getenv("LMPS_ENV")
	switch c.Mode {
	case "SYNTHETIC":
		if c.Database != "fraud_observation_lab" || (env != "local" && env != "ci") {
			return nil, ErrConfiguration
		}
	case "OBSERVATION_SHADOW":
		if c.Database != "lapnet_eslip_db" || env != "observation-shadow" {
			return nil, ErrConfiguration
		}
	default:
		return nil, ErrConfiguration
	}
	sort.Strings(c.Members)
	for i, m := range c.Members {
		if !validText(m, 1024) || (i > 0 && m == c.Members[i-1]) || (c.Mode == "SYNTHETIC" && !strings.HasPrefix(m, "SIM-")) {
			return nil, ErrConfiguration
		}
	}
	sort.Slice(c.Keys, func(i, j int) bool { return c.Keys[i].Version < c.Keys[j].Version })
	c.fingerprints = map[string]string{}
	ok := false
	defer func() {
		if !ok {
			c.Clear()
		}
	}()
	for i := range c.Keys {
		k := &c.Keys[i]
		if !namePattern.MatchString(k.Version) || k.File == "" || filepath.Base(k.File) != k.File || k.File == "." ||
			(i > 0 && k.Version == c.Keys[i-1].Version) {
			return nil, ErrConfiguration
		}
		key, err := privateFile(filepath.Join(filepath.Dir(path), k.File), 32)
		if err != nil || len(key) != 32 {
			return nil, ErrConfiguration
		}
		k.secret = key
		digest := sha256.Sum256(key)
		fingerprint := hex.EncodeToString(digest[:])
		for _, prior := range c.fingerprints {
			if prior == fingerprint {
				return nil, ErrConfiguration
			}
		}
		c.fingerprints[k.Version] = fingerprint
	}
	meta, err := json.Marshal(c.binding())
	if err != nil {
		return nil, ErrConfiguration
	}
	digest := sha256.Sum256(meta)
	c.id = hex.EncodeToString(digest[:])
	ok = true
	return c, nil
}

func (c *Configuration) Clear() {
	for i := range c.Keys {
		clear(c.Keys[i].secret)
	}
}

func (c *Configuration) binding() map[string]any {
	return map[string]any{"mode": c.Mode, "database": c.Database, "consumer": c.Consumer,
		"members": c.Members, "expiresAt": c.ExpiresAt.UTC(), "tokenContract": c.TokenContract, "keys": c.fingerprints}
}

func (c *Configuration) tokens(member, account string) ([]Token, error) {
	position := sort.SearchStrings(c.Members, member)
	if !validText(member, 1024) || !validText(account, 20000) || position >= len(c.Members) || c.Members[position] != member {
		return nil, ErrPayload
	}
	result := make([]Token, 0, len(c.Keys))
	for _, k := range c.Keys {
		if len(k.secret) != 32 {
			return nil, ErrConfiguration
		}
		result = append(result, Token{k.Version, accountToken(k.secret, member, account)})
	}
	return result, nil
}
