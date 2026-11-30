package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/cost"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
)

// A signing rule decides, per message, whether it is signed and with which
// domain's key. Rules come from SIGN_RULES, a JSON list, and are CEL
// expressions compiled once at startup: a rule that does not compile, has
// the wrong type or may cost more than SIGN_RULES_COST_LIMIT stops startup.
//
// Each rule has a name and up to three expressions:
//
//	when        bool, default true: whether this rule applies
//	sign        bool, default as without rules
//	key_domain  string, default as without rules: the From domain, or
//	            SIGN_DOMAIN for forwarded mail
//
// The first rule whose when holds decides; what it does not set stays as
// without rules. The selector and key are the key_domain row's, never the
// rule's. Without a SASL login nothing is signed, whatever a rule says.
type signRule struct {
	name      string
	when      cel.Program
	sign      cel.Program
	keyDomain cel.Program
	// keyDomainSrc is the key_domain expression, for the startup log.
	keyDomainSrc string
}

// ruleInput is what a rule sees: the session and the header block, never
// the body.
type ruleInput struct {
	headers      map[string][]string
	fromDomain   string
	saslLogin    string
	clientAddr   string
	envelopeFrom string
	envelopeRcpt []string
}

func (in ruleInput) activation() map[string]any {
	saslDomain := ""
	if at := strings.LastIndexByte(in.saslLogin, '@'); at >= 0 {
		saslDomain = strings.ToLower(in.saslLogin[at+1:])
	}
	rcpt := in.envelopeRcpt
	if rcpt == nil {
		rcpt = []string{}
	}
	headers := in.headers
	if headers == nil {
		headers = map[string][]string{}
	}
	return map[string]any{
		"headers":       headers,
		"from_domain":   in.fromDomain,
		"sasl_login":    in.saslLogin,
		"sasl_domain":   saslDomain,
		"client_addr":   in.clientAddr,
		"envelope_from": in.envelopeFrom,
		"envelope_rcpt": rcpt,
	}
}

// Bounds the cost estimate works with; a rule whose worst case under them
// exceeds the limit is refused. They follow Postfix's defaults:
// header_size_limit 102400 bytes for the whole block, smtpd_recipient_limit
// 1000, and 320 bytes for an address.
const (
	ruleMaxHeaderBytes = 102400
	ruleMaxFields      = 1000
	ruleMaxRcpts       = 1000
	ruleMaxAddrBytes   = 320

	defaultSignRulesCostLimit = 100000
)

var ruleNameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// ruleDecision is what the rules made of one message.
type ruleDecision struct {
	// rule is the name of the rule that applied; empty when none did.
	rule      string
	sign      bool
	keyDomain string
}

// errRuleKeyDomain is a key_domain that is not a domain name.
var errRuleKeyDomain = errors.New("key_domain is not a domain name")

func ruleEnv() (*cel.Env, error) {
	return cel.NewEnv(
		cel.Variable("headers", cel.MapType(cel.StringType, cel.ListType(cel.StringType))),
		cel.Variable("from_domain", cel.StringType),
		cel.Variable("sasl_login", cel.StringType),
		cel.Variable("sasl_domain", cel.StringType),
		cel.Variable("client_addr", cel.StringType),
		cel.Variable("envelope_from", cel.StringType),
		cel.Variable("envelope_rcpt", cel.ListType(cel.StringType)),
	)
}

// ruleSizes bounds the variables for the cost estimate.
type ruleSizes struct{}

func (ruleSizes) EstimateSize(n cost.AstNode) *cost.SizeEstimate {
	p := n.Path()
	if len(p) == 0 {
		return nil
	}
	var size uint64
	switch strings.Join(p, ".") {
	case "headers", "headers.@values":
		size = ruleMaxFields
	case "headers.@keys", "headers.@values.@items":
		size = ruleMaxHeaderBytes
	case "envelope_rcpt":
		size = ruleMaxRcpts
	case "envelope_rcpt.@items", "from_domain", "sasl_login", "sasl_domain", "client_addr", "envelope_from":
		size = ruleMaxAddrBytes
	default:
		return nil
	}
	e := cost.FixedSizeEstimate(size)
	return &e
}

func (ruleSizes) EstimateCallCost(string, string, *cost.AstNode, []cost.AstNode) *cost.CallEstimate {
	return nil
}

// ruleSpec is one rule as SIGN_RULES writes it.
type ruleSpec struct {
	Name      string `json:"name"`
	When      string `json:"when"`
	Sign      string `json:"sign"`
	KeyDomain string `json:"key_domain"`
}

// parseSignRules compiles SIGN_RULES; empty means no rules.
func parseSignRules(src string, limit uint64) ([]signRule, error) {
	if strings.TrimSpace(src) == "" {
		return nil, nil
	}
	var specs []ruleSpec
	dec := json.NewDecoder(strings.NewReader(src))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&specs); err != nil {
		return nil, fmt.Errorf("config: SIGN_RULES: %w", err)
	}
	env, err := ruleEnv()
	if err != nil {
		return nil, fmt.Errorf("config: SIGN_RULES: %w", err)
	}
	seen := map[string]bool{}
	rules := make([]signRule, 0, len(specs))
	for i, sp := range specs {
		if !ruleNameRE.MatchString(sp.Name) {
			return nil, fmt.Errorf("config: SIGN_RULES[%d]: name %q: lower-case letters, digits and hyphens", i, sp.Name)
		}
		if seen[sp.Name] {
			return nil, fmt.Errorf("config: SIGN_RULES: name %q used twice", sp.Name)
		}
		seen[sp.Name] = true
		if sp.When == "" && sp.Sign == "" && sp.KeyDomain == "" {
			return nil, fmt.Errorf("config: SIGN_RULES %s: no when, sign or key_domain", sp.Name)
		}
		r := signRule{name: sp.Name, keyDomainSrc: sp.KeyDomain}
		for _, f := range []struct {
			field, src string
			want       *cel.Type
			dst        *cel.Program
		}{
			{"when", sp.When, cel.BoolType, &r.when},
			{"sign", sp.Sign, cel.BoolType, &r.sign},
			{"key_domain", sp.KeyDomain, cel.StringType, &r.keyDomain},
		} {
			if f.src == "" {
				continue
			}
			prg, err := compileRuleExpr(env, f.src, f.want, limit)
			if err != nil {
				return nil, fmt.Errorf("config: SIGN_RULES %s.%s: %w", sp.Name, f.field, err)
			}
			*f.dst = prg
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func compileRuleExpr(env *cel.Env, src string, want *cel.Type, limit uint64) (cel.Program, error) {
	ast, iss := env.Compile(src)
	if iss.Err() != nil {
		return nil, iss.Err()
	}
	if !ast.OutputType().IsExactType(want) {
		return nil, fmt.Errorf("gives %s, want %s", ast.OutputType(), want)
	}
	est, err := env.EstimateCost(ast, ruleSizes{})
	if err != nil {
		return nil, fmt.Errorf("cost: %w", err)
	}
	if est.Max > limit {
		return nil, fmt.Errorf("may cost %d, over the limit %d", est.Max, limit)
	}
	return env.Program(ast, cel.CostLimit(limit))
}

// decide runs the rules over one message. def is the decision without
// rules; an error names the rule that failed.
func decide(rules []signRule, in ruleInput, def ruleDecision) (ruleDecision, error) {
	if len(rules) == 0 {
		return def, nil
	}
	act := in.activation()
	for _, r := range rules {
		if r.when != nil {
			ok, err := evalBool(r.when, act)
			if err != nil {
				return ruleDecision{rule: r.name}, fmt.Errorf("when: %w", err)
			}
			if !ok {
				continue
			}
		}
		d := def
		d.rule = r.name
		if r.sign != nil {
			ok, err := evalBool(r.sign, act)
			if err != nil {
				return d, fmt.Errorf("sign: %w", err)
			}
			d.sign = ok
		}
		if r.keyDomain != nil {
			v, err := evalString(r.keyDomain, act)
			if err != nil {
				return d, fmt.Errorf("key_domain: %w", err)
			}
			v = strings.ToLower(strings.TrimSpace(v))
			if !validSignDomain.MatchString(v) {
				return d, fmt.Errorf("%w: %q", errRuleKeyDomain, v)
			}
			d.keyDomain = v
		}
		return d, nil
	}
	return def, nil
}

func evalBool(p cel.Program, act map[string]any) (bool, error) {
	v, err := eval(p, act)
	if err != nil {
		return false, err
	}
	b, ok := v.Value().(bool)
	if !ok {
		return false, fmt.Errorf("gave %s, want bool", v.Type())
	}
	return b, nil
}

func evalString(p cel.Program, act map[string]any) (string, error) {
	v, err := eval(p, act)
	if err != nil {
		return "", err
	}
	s, ok := v.Value().(string)
	if !ok {
		return "", fmt.Errorf("gave %s, want string", v.Type())
	}
	return s, nil
}

func eval(p cel.Program, act map[string]any) (ref.Val, error) {
	v, _, err := p.Eval(act)
	if err != nil {
		return nil, err
	}
	if types.IsError(v) {
		return nil, fmt.Errorf("%v", v)
	}
	return v, nil
}

// quotedDomain finds string literals that look like domain names.
var quotedDomain = regexp.MustCompile(`["']([A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+)["']`)

// alignmentNotes names, per rule that sets key_domain other than to
// from_domain itself, the domains its expression spells out: a key domain
// that is neither the From domain nor its parent does not align for DMARC.
func alignmentNotes(rules []signRule) map[string][]string {
	out := map[string][]string{}
	for _, r := range rules {
		src := strings.TrimSpace(r.keyDomainSrc)
		if src == "" || src == "from_domain" {
			continue
		}
		var lits []string
		for _, m := range quotedDomain.FindAllStringSubmatch(src, -1) {
			lits = append(lits, strings.ToLower(m[1]))
		}
		out[r.name] = lits
	}
	return out
}
