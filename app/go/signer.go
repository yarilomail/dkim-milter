package main

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"net/textproto"
	"strings"
	"time"

	"github.com/0kaba0hub/go-milter"
	"github.com/emersion/go-msgauth/dkim"
)

// lookupTimeout bounds one key lookup: a database query and a Vault decrypt.
const lookupTimeout = 10 * time.Second

// session signs one message as it streams: the signer is made at the end of
// the headers and the body goes straight into it, so no body is held.
type session struct {
	keys *keyCache
	// signAuth is SIGN_AUTH: aligned or any.
	signAuth string
	// signDomain is SIGN_DOMAIN, empty when forwarded mail is not told apart.
	signDomain string
	// hopsBefore is SIGN_HOPS_BEFORE: Received fields every message brings.
	hopsBefore int
	// policy is which fields are signed and how; nil is the default.
	policy  *headerPolicy
	headers bytes.Buffer
	// received counts the Received fields the message came with. Postfix
	// does not pass the one it adds itself.
	received int
	from     string
	queueID  string
	// authUser is the SASL login ({auth_authen}) of the client, empty when
	// the client did not authenticate.
	authUser string

	// rules are SIGN_RULES; the fields below them are kept only when there
	// are rules, which is also when the MTA sends the connect and RCPT
	// steps.
	rules []signRule
	// clientAddr is the client's address, for the whole connection.
	clientAddr   string
	envelopeFrom string
	envelopeRcpt []string
	// fields is the header block by lower-cased name.
	fields map[string][]string

	signer *dkim.Signer
	key    key
	err    error
}

func (s *session) reset() {
	if s.signer != nil {
		_ = s.signer.Close()
	}
	s.headers.Reset()
	s.from, s.queueID, s.authUser = "", "", ""
	s.envelopeFrom, s.envelopeRcpt, s.fields = "", nil, nil
	s.received = 0
	s.signer, s.key, s.err = nil, key{}, nil
}

func (s *session) Connect(_ string, _ string, _ uint16, addr net.IP, _ *milter.Modifier) (milter.Response, error) {
	if addr != nil {
		s.clientAddr = addr.String()
	}
	return milter.RespContinue, nil
}

func (s *session) Helo(string, *milter.Modifier) (milter.Response, error) {
	return milter.RespContinue, nil
}

// MailFrom keeps the SASL login, which Postfix sends with MAIL FROM. It does
// not read the queue id: with smtpd_delay_open_until_valid_rcpt Postfix has
// none until the first accepted RCPT.
func (s *session) MailFrom(from string, m *milter.Modifier) (milter.Response, error) {
	s.reset()
	s.authUser = strings.TrimSpace(m.Macros["{auth_authen}"])
	if s.rules != nil {
		s.envelopeFrom = envelopeAddr(from)
	}
	return milter.RespContinue, nil
}

// envelopeAddr is an SMTP path without its angle brackets.
func envelopeAddr(path string) string {
	return strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(path), "<"), ">")
}

// mayUse says whether the client may have mail of domain signed. Without
// a login never; with SIGN_AUTH=any every login, the listener having let
// in only the accounts it trusts; with aligned only a user of that domain.
func (s *session) mayUse(domain string) bool {
	login := strings.ToLower(s.authUser)
	if login == "" {
		return false
	}
	if s.signAuth == signAuthAny {
		return true
	}
	at := strings.LastIndexByte(login, '@')
	return at >= 0 && login[at+1:] == domain
}

func (s *session) RcptTo(rcpt string, _ *milter.Modifier) (milter.Response, error) {
	if s.rules != nil {
		s.envelopeRcpt = append(s.envelopeRcpt, envelopeAddr(rcpt))
	}
	return milter.RespContinue, nil
}

// Header keeps the field as it came: the MTA hands folded values with LF.
func (s *session) Header(name, value string, _ *milter.Modifier) (milter.Response, error) {
	v := strings.ReplaceAll(value, "\r\n", "\n")
	v = strings.ReplaceAll(v, "\n", "\r\n")
	fmt.Fprintf(&s.headers, "%s: %s\r\n", name, v)
	if strings.EqualFold(name, "From") && s.from == "" {
		s.from = value
	}
	if strings.EqualFold(name, "Received") {
		s.received++
	}
	if s.rules != nil {
		if s.fields == nil {
			s.fields = map[string][]string{}
		}
		k := strings.ToLower(name)
		s.fields[k] = append(s.fields[k], value)
	}
	return milter.RespContinue, nil
}

// forwarded says whether the message came through more hops than the ones
// between yarilo and this signer. Postfix hides its own Received from
// milters, so yarilo's own mail brings exactly hopsBefore of them.
func (s *session) forwarded() bool {
	return s.signDomain != "" && s.received > s.hopsBefore
}

// Headers picks the key; a message that will not be signed is accepted here,
// so the MTA sends this milter no body for it.
func (s *session) Headers(_ textproto.MIMEHeader, m *milter.Modifier) (milter.Response, error) {
	s.queueID = m.Macros["i"]
	domain := fromDomain(s.from)
	log := slog.With("queue_id", s.queueID, "domain", domain)
	if domain == "" {
		signResults.WithLabelValues("no_from").Inc()
		log.Info("dkim: not signed, no From domain")
		return milter.RespAccept, nil
	}
	def := ruleDecision{keyDomain: domain}
	if s.forwarded() {
		// The forwarder's own domain signs: the author's domain did not send
		// this copy, and its key must not vouch for what another host passed.
		def.keyDomain = s.signDomain
		log = slog.With("queue_id", s.queueID, "domain", def.keyDomain, "forwarded", true)
		def.sign = s.authUser != ""
	} else {
		def.sign = s.mayUse(domain)
	}
	// Without a login nothing is signed, rules or not.
	if s.authUser == "" {
		signResults.WithLabelValues("unauthorized").Inc()
		log.Warn("dkim: not signed, the client may not sign for the From domain", "auth_user", s.authUser)
		return milter.RespAccept, nil
	}
	d, err := decide(s.rules, ruleInput{
		headers: s.fields, fromDomain: domain, saslLogin: s.authUser, clientAddr: s.clientAddr,
		envelopeFrom: s.envelopeFrom, envelopeRcpt: s.envelopeRcpt,
	}, def)
	if err != nil {
		ruleFailures.WithLabelValues(d.rule, "error").Inc()
		signResults.WithLabelValues("rule_failed").Inc()
		log.Warn("dkim: not signed, the signing rule failed", "rule", d.rule, "err", err)
		return milter.RespAccept, nil
	}
	if d.rule != "" {
		log = slog.With("queue_id", s.queueID, "domain", d.keyDomain, "rule", d.rule)
	}
	if !d.sign {
		if def.sign {
			signResults.WithLabelValues("not_signed_by_rule").Inc()
			log.Info("dkim: not signed, by rule")
		} else {
			signResults.WithLabelValues("unauthorized").Inc()
			log.Warn("dkim: not signed, the client may not sign for the From domain", "auth_user", s.authUser)
		}
		return milter.RespAccept, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), lookupTimeout)
	k, ok, err := s.keys.lookup(ctx, d.keyDomain)
	cancel()
	if err != nil {
		// lookup fails only as errUnavailable: no key in the cache and none to
		// be read now. The MTA keeps the message and tries again, rather than
		// sending it unsigned.
		signResults.WithLabelValues("tempfail").Inc()
		log.Warn("dkim: tempfail, the key cannot be read", "err", err)
		return milter.RespTempFail, nil
	}
	if !ok {
		if d.keyDomain != def.keyDomain {
			ruleFailures.WithLabelValues(d.rule, "no_key").Inc()
		}
		signResults.WithLabelValues("no_key").Inc()
		log.Info("dkim: not signed, no key for the domain")
		return milter.RespAccept, nil
	}
	sg, err := newMessageSigner(k, s.policy, s.headers.Bytes())
	if err != nil {
		signResults.WithLabelValues("error").Inc()
		log.Error("dkim: not signed", "err", err)
		return milter.RespAccept, nil
	}
	s.signer, s.key = sg, k
	return milter.RespContinue, nil
}

func (s *session) BodyChunk(chunk []byte, _ *milter.Modifier) (milter.Response, error) {
	if s.signer != nil && s.err == nil {
		if _, err := s.signer.Write(chunk); err != nil {
			s.err = fmt.Errorf("dkim: write body: %w", err)
		}
	}
	return milter.RespContinue, nil
}

// Body finishes the signature; a message the signer cannot sign is accepted
// unsigned, never held.
func (s *session) Body(m *milter.Modifier) (milter.Response, error) {
	defer s.reset()
	if q := m.Macros["i"]; q != "" {
		s.queueID = q
	}
	log := slog.With("queue_id", s.queueID, "domain", s.key.domain)
	if s.signer == nil {
		return milter.RespAccept, nil
	}
	sg := s.signer
	s.signer = nil
	value, err := finishSignature(sg, s.err)
	if err != nil {
		signResults.WithLabelValues("error").Inc()
		log.Error("dkim: not signed", "err", err)
		return milter.RespAccept, nil
	}
	if err := m.InsertHeader(0, "DKIM-Signature", value); err != nil {
		signResults.WithLabelValues("error").Inc()
		return nil, fmt.Errorf("dkim: insert header: %w", err)
	}
	signResults.WithLabelValues("signed").Inc()
	log.Info("dkim: signed", "selector", s.key.selector)
	return milter.RespAccept, nil
}

func (s *session) Abort(*milter.Modifier) error {
	s.reset()
	return nil
}

// newMessageSigner starts a signature over the given header block; a nil
// policy is the default one.
func newMessageSigner(k key, p *headerPolicy, headers []byte) (*dkim.Signer, error) {
	if p == nil {
		p = defaultPolicy()
	}
	sg, err := dkim.NewSigner(&dkim.SignOptions{
		Domain:                 k.domain,
		Selector:               k.selector,
		Signer:                 k.signer,
		HeaderCanonicalization: p.headerCano,
		BodyCanonicalization:   p.bodyCano,
		HeaderKeys:             p.keys(headers),
	})
	if err != nil {
		return nil, fmt.Errorf("dkim: signer: %w", err)
	}
	if _, err := sg.Write(headers); err != nil {
		_ = sg.Close()
		return nil, fmt.Errorf("dkim: write headers: %w", err)
	}
	if _, err := sg.Write([]byte("\r\n")); err != nil {
		_ = sg.Close()
		return nil, fmt.Errorf("dkim: write: %w", err)
	}
	return sg, nil
}

// finishSignature closes the signer and returns the DKIM-Signature value.
func finishSignature(sg *dkim.Signer, writeErr error) (string, error) {
	closeErr := sg.Close()
	if writeErr != nil {
		return "", writeErr
	}
	if closeErr != nil {
		return "", fmt.Errorf("dkim: sign: %w", closeErr)
	}
	field := strings.TrimSuffix(sg.Signature(), "\r\n")
	name, value, ok := strings.Cut(field, ":")
	if !ok || !strings.EqualFold(strings.TrimSpace(name), "DKIM-Signature") {
		return "", fmt.Errorf("dkim: unexpected signature field %q", field)
	}
	return strings.TrimLeft(value, " "), nil
}

// sign returns the DKIM-Signature field value for a whole message.
func sign(k key, headers, body []byte) (string, error) {
	return signWith(k, nil, headers, body)
}

// signWith signs a whole message under p.
func signWith(k key, p *headerPolicy, headers, body []byte) (string, error) {
	sg, err := newMessageSigner(k, p, headers)
	if err != nil {
		return "", err
	}
	_, werr := sg.Write(body)
	return finishSignature(sg, werr)
}

// fromDomain is the domain of the first address in a From value, lower case.
func fromDomain(from string) string {
	if from == "" {
		return ""
	}
	addrs, err := mail.ParseAddressList(from)
	if err != nil || len(addrs) == 0 {
		return ""
	}
	at := strings.LastIndexByte(addrs[0].Address, '@')
	if at < 0 {
		return ""
	}
	return strings.ToLower(addrs[0].Address[at+1:])
}
