package main

import (
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultListenAddr   = "0.0.0.0:8891"
	defaultMetricsAddr  = "0.0.0.0:8081"
	defaultCacheSize    = 10000
	defaultCacheTTL     = 600
	defaultCacheMissTTL = 60
	defaultDBMaxOpen    = 10
	// Postfix keeps one milter connection for a whole SMTP session and is
	// silent on it while the client sends, so the read timeout outlasts any
	// session; it only frees connections that nobody will use again.
	defaultMilterRead = 3600
	// defaultLookupTimeout bounds one key lookup, in seconds.
	defaultLookupTimeout  = 10
	defaultMilterWrite    = 60
	defaultSignHopsBefore = 0
	defaultSATokenFile    = "/var/run/secrets/kubernetes.io/serviceaccount/token"

	// SIGN_AUTH: which authenticated clients have mail signed. aligned: a
	// login whose domain is the From domain. any: every login, for a
	// listener where only trusted accounts can authenticate. Without a
	// login nothing is signed in either mode.
	signAuthAligned = "aligned"
	signAuthAny     = "any"
)

// validSignDomain is a domain name: labels of letters, digits and hyphens.
var validSignDomain = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

type config struct {
	listenAddr  string
	metricsAddr string

	dbDriver  string // postgres | mysql
	dbDSN     string
	dbMaxOpen int
	query     string

	decrypt string // vault | none
	vault   vaultConfig

	cacheSize    int
	cacheTTL     time.Duration
	cacheMissTTL time.Duration

	milterRead  time.Duration
	milterWrite time.Duration
	// lookupTimeout is LOOKUP_TIMEOUT_SECONDS: one key lookup, a database
	// query and a Vault decrypt.
	lookupTimeout time.Duration

	signAuth string
	// signDomain is SIGN_DOMAIN: when set, a forwarded message is signed
	// with this domain's key instead of its From domain's.
	signDomain string
	// signHopsBefore is SIGN_HOPS_BEFORE: the Postfix hops between yarilo and
	// this signer, whose Received every message brings.
	signHopsBefore int
	// policy is SIGN_HEADERS, OMIT_HEADERS, OVERSIGN_HEADERS and
	// CANONICALIZATION.
	policy *headerPolicy
	// signRules is SIGN_RULES, compiled; nil without rules.
	signRules []signRule
	// signRulesCostLimit is SIGN_RULES_COST_LIMIT: the most one expression
	// may cost, estimated at startup and enforced per message.
	signRulesCostLimit int
}

// defaultQueries read one domain's newest row, the domain compared without
// case and surrounding spaces; the placeholder is the driver's. The schema's
// index is on the same expression. arc and arc-* are arc-milter's selectors,
// its keys in the same table, and never sign DKIM.
var defaultQueries = map[string]string{
	"postgres": "SELECT domain, selector, private_key_enc FROM dkim WHERE lower(trim(domain)) = $1 AND selector <> 'arc' AND selector NOT LIKE 'arc-%' ORDER BY created_at DESC, id DESC LIMIT 1",
	"mysql":    "SELECT domain, selector, private_key_enc FROM dkim WHERE lower(trim(domain)) = ? AND selector <> 'arc' AND selector NOT LIKE 'arc-%' ORDER BY created_at DESC, id DESC LIMIT 1",
}

// nonNegative reads a whole number of zero or more.
func nonNegative(name string, def int) (int, error) {
	v, err := strconv.Atoi(env(name, strconv.Itoa(def)))
	if err != nil || v < 0 {
		return 0, fmt.Errorf("config: %s %q: a whole number of 0 or more", name, os.Getenv(name))
	}
	return v, nil
}

// positive reads a whole number above zero.
func positive(name string, def int) (int, error) {
	v, err := strconv.Atoi(env(name, strconv.Itoa(def)))
	if err != nil || v <= 0 {
		return 0, fmt.Errorf("config: %s %q: a whole number above 0", name, os.Getenv(name))
	}
	return v, nil
}

type vaultConfig struct {
	addr        string
	authPath    string
	role        string
	tokenFile   string
	caCert      string
	transitPath string
	transitKey  string
}

func env(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func loadConfig() (config, error) {
	c := config{
		listenAddr:  env("LISTEN_ADDR", defaultListenAddr),
		metricsAddr: env("METRICS_ADDR", defaultMetricsAddr),
		dbDriver:    strings.ToLower(env("DB_DRIVER", "postgres")),
		dbDSN:       os.Getenv("DB_DSN"),
		decrypt:     strings.ToLower(env("KEY_DECRYPT", "vault")),
		vault: vaultConfig{
			addr:        os.Getenv("VAULT_ADDR"),
			authPath:    env("VAULT_AUTH_PATH", "kubernetes"),
			role:        os.Getenv("VAULT_ROLE"),
			tokenFile:   env("VAULT_SA_TOKEN_FILE", defaultSATokenFile),
			caCert:      os.Getenv("VAULT_CACERT"),
			transitPath: env("VAULT_TRANSIT_PATH", "transit"),
			transitKey:  env("VAULT_TRANSIT_KEY", "dkim"),
		},
	}
	var err error
	if c.cacheSize, err = positive("KEY_CACHE_SIZE", defaultCacheSize); err != nil {
		return c, err
	}
	ttl, err := positive("KEY_CACHE_TTL_SECONDS", defaultCacheTTL)
	if err != nil {
		return c, err
	}
	miss, err := positive("KEY_CACHE_MISS_TTL_SECONDS", defaultCacheMissTTL)
	if err != nil {
		return c, err
	}
	c.cacheTTL, c.cacheMissTTL = time.Duration(ttl)*time.Second, time.Duration(miss)*time.Second
	if c.dbMaxOpen, err = positive("DB_MAX_OPEN_CONNS", defaultDBMaxOpen); err != nil {
		return c, err
	}
	read, err := positive("MILTER_READ_TIMEOUT_SECONDS", defaultMilterRead)
	if err != nil {
		return c, err
	}
	write, err := positive("MILTER_WRITE_TIMEOUT_SECONDS", defaultMilterWrite)
	if err != nil {
		return c, err
	}
	c.milterRead, c.milterWrite = time.Duration(read)*time.Second, time.Duration(write)*time.Second
	lookup, err := positive("LOOKUP_TIMEOUT_SECONDS", defaultLookupTimeout)
	if err != nil {
		return c, err
	}
	c.lookupTimeout = time.Duration(lookup) * time.Second
	switch c.signAuth = strings.ToLower(env("SIGN_AUTH", signAuthAligned)); c.signAuth {
	case signAuthAligned, signAuthAny:
	default:
		return c, fmt.Errorf("config: SIGN_AUTH %q: aligned or any", c.signAuth)
	}
	c.signDomain = strings.ToLower(strings.TrimSpace(os.Getenv("SIGN_DOMAIN")))
	if c.signDomain != "" && !validSignDomain.MatchString(c.signDomain) {
		return c, fmt.Errorf("config: SIGN_DOMAIN %q: a domain name", c.signDomain)
	}
	if c.signHopsBefore, err = nonNegative("SIGN_HOPS_BEFORE", defaultSignHopsBefore); err != nil {
		return c, err
	}
	if c.policy, err = newHeaderPolicy(env("SIGN_HEADERS", defaultSignHeaders), env("OMIT_HEADERS", defaultOmitHeaders),
		env("OVERSIGN_HEADERS", defaultOversignHeaders), env("CANONICALIZATION", defaultCanonicalization)); err != nil {
		return c, err
	}
	if c.signRulesCostLimit, err = positive("SIGN_RULES_COST_LIMIT", defaultSignRulesCostLimit); err != nil {
		return c, err
	}
	if c.signRules, err = parseSignRules(os.Getenv("SIGN_RULES"), uint64(c.signRulesCostLimit)); err != nil {
		return c, err
	}
	def, ok := defaultQueries[c.dbDriver]
	if !ok {
		return c, fmt.Errorf("config: DB_DRIVER %q: postgres or mysql", c.dbDriver)
	}
	c.query = env("DKIM_SQL_QUERY", def)
	if c.dbDSN == "" {
		return c, fmt.Errorf("config: DB_DSN is required")
	}
	switch c.decrypt {
	case "none":
	case "vault":
		if c.vault.addr == "" || c.vault.role == "" {
			return c, fmt.Errorf("config: KEY_DECRYPT=vault needs VAULT_ADDR and VAULT_ROLE")
		}
	default:
		return c, fmt.Errorf("config: KEY_DECRYPT %q: vault or none", c.decrypt)
	}
	return c, nil
}
