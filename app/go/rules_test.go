package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/0kaba0hub/go-milter"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// A rule that does not compile, gives the wrong type, may cost more than
// the limit, or is written wrong stops startup; a good one loads.
func TestSignRulesAreCheckedAtStartup(t *testing.T) {
	for _, tc := range []struct {
		name, src, err string
	}{
		{"none", ``, ""},
		{"first case", `[{"name":"sign-as","key_domain":"\"x-sign-as\" in headers ? \"relay.example.org\" : from_domain"}]`, ""},
		{"yarilo generated", `[{"name":"yarilo-generated","when":"sasl_login == \"sieve_relay\"","sign":"!(\"x-sieve-redirected-from\" in headers)"}]`, ""},
		{"syntax", `[{"name":"a","sign":"sasl_login =="}]`, "SIGN_RULES a.sign"},
		{"unknown variable", `[{"name":"a","sign":"body.size() > 0"}]`, "undeclared reference"},
		{"sign gives a string", `[{"name":"a","sign":"from_domain"}]`, "want bool"},
		{"key_domain gives a bool", `[{"name":"a","key_domain":"true"}]`, "want string"},
		{"over the cost limit", `[{"name":"a","sign":"headers.all(k, headers[k].all(v, v.matches('^(a+)+$')))"}]`, "over the limit"},
		{"unknown field", `[{"name":"a","sign":"true","selector":"\"s1\""}]`, "unknown field"},
		{"bad name", `[{"name":"A b","sign":"true"}]`, "lower-case letters"},
		{"name twice", `[{"name":"a","sign":"true"},{"name":"a","sign":"false"}]`, "used twice"},
		{"empty rule", `[{"name":"a"}]`, "no when, sign or key_domain"},
		{"not a list", `{"name":"a"}`, "SIGN_RULES"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseSignRules(tc.src, defaultSignRulesCostLimit)
			if tc.err == "" {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("err = %v, want one naming %q", err, tc.err)
			}
		})
	}
}

// The first rule whose when holds decides; what it leaves unset keeps the
// decision without rules, and with no rule applying that decision stands.
func TestTheFirstRuleThatAppliesDecides(t *testing.T) {
	rules, err := parseSignRules(`[
		{"name":"skip-lists","when":"\"list-id\" in headers","sign":"false"},
		{"name":"sign-as","when":"\"x-sign-as\" in headers","key_domain":"\"relay.example.org\""},
		{"name":"never-reached","when":"\"x-sign-as\" in headers","key_domain":"\"other.example\""}
	]`, defaultSignRulesCostLimit)
	if err != nil {
		t.Fatal(err)
	}
	def := ruleDecision{sign: true, keyDomain: "example.org"}
	for _, tc := range []struct {
		name    string
		headers map[string][]string
		want    ruleDecision
	}{
		{"none applies", map[string][]string{"subject": {"hi"}}, def},
		{"first", map[string][]string{"list-id": {"x"}, "x-sign-as": {"1"}}, ruleDecision{rule: "skip-lists", keyDomain: "example.org"}},
		{"second, sign kept", map[string][]string{"x-sign-as": {"1"}}, ruleDecision{rule: "sign-as", sign: true, keyDomain: "relay.example.org"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decide(rules, ruleInput{headers: tc.headers, fromDomain: "example.org"}, def)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// Every input the rules are promised reaches them, the SASL domain lower case.
func TestARuleSeesEveryInput(t *testing.T) {
	rules, err := parseSignRules(`[{"name":"all","sign":
		"headers['subject'][0] == 'hi' && from_domain == 'example.org' && sasl_login == 'Bob@Example.ORG' && sasl_domain == 'example.org' && client_addr == '192.0.2.7' && envelope_from == 'bob@example.org' && envelope_rcpt == ['a@x.test', 'b@y.test']"}]`, defaultSignRulesCostLimit)
	if err != nil {
		t.Fatal(err)
	}
	got, err := decide(rules, ruleInput{
		headers: map[string][]string{"subject": {"hi"}}, fromDomain: "example.org", saslLogin: "Bob@Example.ORG",
		clientAddr: "192.0.2.7", envelopeFrom: "bob@example.org", envelopeRcpt: []string{"a@x.test", "b@y.test"},
	}, ruleDecision{})
	if err != nil || !got.sign {
		t.Fatalf("got %+v, %v; want sign", got, err)
	}
}

// A rule that fails at runtime or gives something that is not a domain
// name is an error naming the rule; the caller leaves the message unsigned.
func TestARuleThatFailsIsAnError(t *testing.T) {
	for _, tc := range []struct{ name, src string }{
		{"missing key", `[{"name":"boom","key_domain":"headers['x-sign-as'][0]"}]`},
		{"not a domain", `[{"name":"boom","key_domain":"'not a domain'"}]`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules, err := parseSignRules(tc.src, defaultSignRulesCostLimit)
			if err != nil {
				t.Fatal(err)
			}
			d, err := decide(rules, ruleInput{fromDomain: "example.org"}, ruleDecision{sign: true, keyDomain: "example.org"})
			if err == nil || d.rule != "boom" {
				t.Fatalf("got %+v, %v; want an error from rule boom", d, err)
			}
		})
	}
}

// The startup log names a rule whose key_domain may leave the From domain,
// with the domains it spells out.
func TestAlignmentNotes(t *testing.T) {
	rules, err := parseSignRules(`[
		{"name":"sign-as","key_domain":"\"x-sign-as\" in headers ? \"Relay.Example.org\" : from_domain"},
		{"name":"plain","key_domain":"from_domain"},
		{"name":"skip","sign":"false"}
	]`, defaultSignRulesCostLimit)
	if err != nil {
		t.Fatal(err)
	}
	got := alignmentNotes(rules)
	if len(got) != 1 || len(got["sign-as"]) != 1 || got["sign-as"][0] != "relay.example.org" {
		t.Errorf("notes = %v, want only sign-as with relay.example.org", got)
	}
}

// ruleServer serves sessions with the given rules, aligned, over TCP.
func ruleServer(t *testing.T, rules []signRule, c *keyCache) string {
	return ruleServerAuth(t, rules, c, signAuthAligned)
}

func ruleServerAuth(t *testing.T, rules []signRule, c *keyCache, auth string) string {
	t.Helper()
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := newMilterServer(config{milterRead: time.Minute, milterWrite: time.Minute, signAuth: auth, signRules: rules}, c)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}

type ruleMsg struct {
	auth, rcpt string
	headers    [][2]string
}

// sendHeaders runs a message through the end of its headers, connect and
// RCPT included, and returns whether the milter went on to sign it.
func sendHeaders(t *testing.T, addr string, m ruleMsg) bool {
	t.Helper()
	cl := milter.NewClientWithOptions("tcp", addr, milter.ClientOptions{
		ActionMask: milter.OptAddHeader, ProtocolMask: milter.OptNoHelo,
		ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second,
	})
	t.Cleanup(func() { _ = cl.Close() })
	sess, err := cl.Session()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	if !sess.ProtocolOption(milter.OptNoRcptTo) {
		if _, err := sess.Conn("client.test", milter.FamilyInet, 25, "192.0.2.7"); err != nil {
			t.Fatal(err)
		}
	}
	if m.auth != "" {
		if err := sess.Macros(milter.CodeMail, "{auth_authen}", m.auth); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := sess.Mail("<alice@example.org>", nil); err != nil {
		t.Fatal(err)
	}
	if !sess.ProtocolOption(milter.OptNoRcptTo) {
		if _, err := sess.Rcpt("<"+m.rcpt+">", nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, h := range m.headers {
		if _, err := sess.HeaderField(h[0], h[1]); err != nil {
			t.Fatal(err)
		}
	}
	act, err := sess.HeaderEnd()
	if err != nil {
		t.Fatal(err)
	}
	return act.Code == milter.ActContinue
}

// sandboxRules reads the signRules of values-sandbox-fwd.yaml as the chart
// passes them: each rule's name, when and sign, single-quoted.
func sandboxRules(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile("../../helm_values/values-sandbox-fwd.yaml")
	if err != nil {
		t.Fatal(err)
	}
	_, block, ok := strings.Cut(string(raw), "\nsignRules:\n")
	if !ok {
		t.Fatal("values-sandbox-fwd.yaml has no signRules")
	}
	field := regexp.MustCompile(`^\s+(?:- )?(name|when|sign|key_domain): '?(.*?)'?$`)
	var specs []map[string]string
	for _, line := range strings.Split(block, "\n") {
		if line != "" && !strings.HasPrefix(line, " ") {
			break
		}
		m := field.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		if m[1] == "name" {
			specs = append(specs, map[string]string{})
		}
		specs[len(specs)-1][m[1]] = m[2]
	}
	out, err := json.Marshal(specs)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// The sandbox's rule on dkim-milter-fwd (signAuth any, behind relay-fwd-out,
// where relay-fwd logs in as fwd_out): a message is signed only with its own
// From domain's key. yarilo's own mail is signed; a redirect, which carries
// X-Sieve-Redirected-From, is not signed at all, and no forwarder's domain
// signs anything.
func TestOnlyYariloGeneratedMailIsSignedOnTheWayOut(t *testing.T) {
	tb := &table{rows: map[string]row{
		"example.org":     {"example.org", "s1", pkcs8PEM(t, edKey(t))},
		"fwd.example.org": {"fwd.example.org", "f1", pkcs8PEM(t, edKey(t))},
	}}
	c, _ := newTestCache(tb, plainKeys{}, 10)
	rules, err := parseSignRules(sandboxRules(t), defaultSignRulesCostLimit)
	if err != nil {
		t.Fatalf("the sandbox's rules do not load: %v", err)
	}
	if len(rules) != 1 || rules[0].name != "yarilo-generated" {
		t.Fatalf("sandbox rules = %+v, want yarilo-generated alone", rules)
	}
	addr := ruleServerAuth(t, rules, c, signAuthAny)
	from := [2]string{"From", "Alice <alice@example.org>"}
	sieve := [2]string{"X-Sieve", "yarilo"}
	for _, tc := range []struct {
		name    string
		m       ruleMsg
		signed  bool
		counter string
	}{
		{"vacation reply", ruleMsg{"fwd_out@d00001.test", "bob@example.net", [][2]string{sieve, from, {"Auto-Submitted", "auto-replied (vacation)"}}}, true, "signed"},
		{"rejection", ruleMsg{"fwd_out@d00001.test", "bob@example.net", [][2]string{sieve, from, {"Auto-Submitted", "auto-replied (rejected)"}}}, true, "signed"},
		{"notification", ruleMsg{"fwd_out@d00001.test", "bob@example.net", [][2]string{sieve, from, {"Auto-Submitted", "auto-notified"}}}, true, "signed"},
		{"redirect", ruleMsg{"fwd_out@d00001.test", "bob@example.net", [][2]string{sieve, {"X-Sieve-Redirected-From", "alice@example.org"}, {"Received", "by relay-fwd"}, {"Received", "by mx"}, from}}, false, "not_signed_by_rule"},
		{"another login", ruleMsg{"someone", "bob@example.net", [][2]string{sieve, from}}, false, "not_signed_by_rule"},
		{"no login", ruleMsg{"", "bob@example.net", [][2]string{sieve, from}}, false, "unauthorized"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := testutil.ToFloat64(signResults.WithLabelValues(tc.counter))
			queries := tb.count()
			if got := sendHeaders(t, addr, tc.m); got != tc.signed {
				t.Fatalf("signing = %v, want %v", got, tc.signed)
			}
			if tc.counter != "signed" {
				if d := testutil.ToFloat64(signResults.WithLabelValues(tc.counter)) - before; d != 1 {
					t.Errorf("%s moved by %v, want 1", tc.counter, d)
				}
			}
			if !tc.signed && tb.count() != queries {
				t.Error("a key was looked up for a message that is not signed")
			}
		})
	}
	if _, ok := c.entries["fwd.example.org"]; ok {
		t.Error("the forwarder's key was read")
	}
}

// The issue's first case: with the header, the fixed domain's key signs;
// without it, the From domain's. A key_domain with no key row, or a rule
// that fails, leaves the message unsigned and counts it against the rule.
func TestARuleChoosesTheKeyDomain(t *testing.T) {
	k := edKey(t)
	tb := &table{rows: map[string]row{
		"example.org":       {"example.org", "s1", pkcs8PEM(t, edKey(t))},
		"relay.example.org": {"relay.example.org", "r1", pkcs8PEM(t, k)},
	}}
	c, _ := newTestCache(tb, plainKeys{}, 10)
	rules, err := parseSignRules(`[
		{"name":"fails","when":"\"x-boom\" in headers","key_domain":"headers['x-missing'][0]"},
		{"name":"no-row","when":"\"x-nokey\" in headers","key_domain":"\"nokey.example.org\""},
		{"name":"sign-as","key_domain":"\"x-sign-as\" in headers ? \"relay.example.org\" : from_domain"}
	]`, defaultSignRulesCostLimit)
	if err != nil {
		t.Fatal(err)
	}
	addr := ruleServer(t, rules, c)
	from := [2]string{"From", "Alice <alice@example.org>"}
	user := "alice@example.org"

	before := tb.count()
	if !sendHeaders(t, addr, ruleMsg{user, "bob@example.net", [][2]string{from, {"X-Sign-As", "1"}}}) {
		t.Fatal("not signed with the header")
	}
	if _, ok := c.entries["relay.example.org"]; !ok {
		t.Error("relay.example.org's key was not the one looked up")
	}
	if !sendHeaders(t, addr, ruleMsg{user, "bob@example.net", [][2]string{from}}) {
		t.Fatal("not signed without the header")
	}
	if tb.count()-before != 2 {
		t.Errorf("key queries = %d, want one per domain", tb.count()-before)
	}

	for _, tc := range []struct{ rule, reason, header string }{
		{"fails", "error", "X-Boom"},
		{"no-row", "no_key", "X-NoKey"},
	} {
		was := testutil.ToFloat64(ruleFailures.WithLabelValues(tc.rule, tc.reason))
		if sendHeaders(t, addr, ruleMsg{user, "bob@example.net", [][2]string{from, {tc.header, "1"}}}) {
			t.Errorf("%s: signed, want unsigned", tc.rule)
		}
		if d := testutil.ToFloat64(ruleFailures.WithLabelValues(tc.rule, tc.reason)) - was; d != 1 {
			t.Errorf("%s: dkim_rule_failures_total{reason=%q} moved by %v", tc.rule, tc.reason, d)
		}
	}
}

// The connect and RCPT steps are asked for only when there are rules.
func TestTheProtocolAsksForConnectAndRcptOnlyWithRules(t *testing.T) {
	rules, err := parseSignRules(`[{"name":"a","sign":"true"}]`, defaultSignRulesCostLimit)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		rules []signRule
		skip  bool
	}{{nil, true}, {rules, false}} {
		srv := newMilterServer(config{signRules: tc.rules}, nil)
		got := srv.Protocol&milter.OptNoConnect != 0 && srv.Protocol&milter.OptNoRcptTo != 0
		if got != tc.skip {
			t.Errorf("rules=%d: connect and RCPT skipped = %v, want %v", len(tc.rules), got, tc.skip)
		}
	}
}

// The first case through a whole session, against signing without rules:
// time and allocations per message.
func BenchmarkSignWithRules(b *testing.B) {
	rules, err := parseSignRules(`[{"name":"sign-as","key_domain":"\"x-sign-as\" in headers ? \"relay.example.org\" : from_domain"}]`, defaultSignRulesCostLimit)
	if err != nil {
		b.Fatal(err)
	}
	for _, bc := range []struct {
		name  string
		rules []signRule
	}{{"without rules", nil}, {"first case", rules}} {
		b.Run(bc.name, func(b *testing.B) {
			s := &session{keys: benchCache(b), signAuth: signAuthAligned, rules: bc.rules}
			m := &milter.Modifier{Macros: map[string]string{"{auth_authen}": "alice@example.org", "i": "Q1"}}
			b.ReportAllocs()
			for b.Loop() {
				_, _ = s.MailFrom("<alice@example.org>", m)
				_, _ = s.RcptTo("<bob@example.net>", m)
				for _, line := range strings.Split(strings.TrimSuffix(testHeaders, "\r\n"), "\r\n") {
					name, value, _ := strings.Cut(line, ": ")
					_, _ = s.Header(name, value, m)
				}
				if r, _ := s.Headers(nil, m); r != milter.RespContinue {
					b.Fatalf("not signed: %v", r)
				}
				_, _ = s.BodyChunk([]byte(testBody), m)
				sg := s.signer
				s.signer = nil
				if _, err := finishSignature(sg, s.err); err != nil {
					b.Fatal(err)
				}
				s.reset()
			}
		})
	}
}

// benchCache holds example.org's key, already read.
func benchCache(b *testing.B) *keyCache {
	b.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		b.Fatal(err)
	}
	p := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	c, _ := newTestCache(&table{rows: map[string]row{"example.org": {"example.org", "s1", p}}}, plainKeys{}, 10)
	if _, ok, err := c.lookup(b.Context(), "example.org"); !ok || err != nil {
		b.Fatalf("warming the cache: %v %v", ok, err)
	}
	return c
}
