// Package webhooksignatures verifies webhook signatures for Laravel for Go: GitHub, Mailgun,
// Postmark, Resend (Svix), SendGrid and AWS SNS, either directly through [Signatures.Verify] or
// with the [Verify] route middleware, which answers 403 when the signature doesn't hold.
package webhooksignatures

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/httpclient"
	"go.laravel.com/web"
)

// MaxBody is the largest body the middleware reads (bytes).
const MaxBody = 2 << 20

// Provider is a supported webhook sender.
type Provider string

// Providers.
const (
	// GitHub signs with X-Hub-Signature-256 (or legacy X-Hub-Signature) HMAC. Secret: the webhook
	// secret.
	GitHub Provider = "github"
	// Mailgun signs HMAC-SHA256 of timestamp + token. Secret: the webhook signing key.
	Mailgun Provider = "mailgun"
	// Postmark uses HTTP basic auth. Secret: user:password.
	Postmark Provider = "postmark"
	// Resend signs with Svix HMAC-SHA256. Secret: the signing secret (whsec_...).
	Resend Provider = "resend"
	// SendGrid signs ECDSA P-256 over timestamp + body. Secret: the verification key (base64 DER
	// or PEM).
	SendGrid Provider = "sendgrid"
	// SNS signs RSA, checked against the AWS certificate. Secret: the expected TopicArn.
	SNS Provider = "sns"
)

// Providers lists every supported provider.
var Providers = []Provider{GitHub, Mailgun, Postmark, Resend, SendGrid, SNS}

// ParseProvider finds a provider by name, case insensitive.
func ParseProvider(name string) (Provider, error) {
	for _, p := range Providers {
		if strings.EqualFold(string(p), name) {
			return p, nil
		}
	}
	return "", fmt.Errorf("webhooksignatures: unsupported webhook signature provider [%s]", name)
}

// Config holds one secret per provider and the replay windows.
type Config struct {
	GitHub   string // GITHUB_WEBHOOK_SECRET
	Mailgun  string // WEBHOOK_MAILGUN_SIGNING_KEY
	Postmark string // WEBHOOK_POSTMARK_BASIC_AUTH (user:password)
	Resend   string // WEBHOOK_RESEND_SECRET
	SendGrid string // WEBHOOK_SENDGRID_VERIFICATION_KEY
	SNS      string // WEBHOOK_SNS_TOPIC_ARN
	// Tolerance is the replay window for timestamped providers, default 5 minutes.
	Tolerance time.Duration
	// SNSTolerance is the replay window for SNS, default 1 hour (AWS's recommendation).
	SNSTolerance time.Duration
}

// DefaultConfig is the config without env vars.
func DefaultConfig() Config { return Config{Tolerance: 5 * time.Minute, SNSTolerance: time.Hour} }

// Secret returns the configured secret of a provider.
func (c Config) Secret(p Provider) string {
	return map[Provider]string{GitHub: c.GitHub, Mailgun: c.Mailgun, Postmark: c.Postmark,
		Resend: c.Resend, SendGrid: c.SendGrid, SNS: c.SNS}[p]
}

// Webhook is what a verifier sees of the request: its headers and raw body.
type Webhook struct {
	Header http.Header
	Body   []byte
}

// input is the body as a JSON object, or as a form (a=1&b=2).
func (w Webhook) input() map[string]any {
	dec := json.NewDecoder(bytes.NewReader(w.Body))
	dec.UseNumber()
	var obj map[string]any
	if dec.Decode(&obj) == nil && obj != nil {
		return obj
	}
	form, err := url.ParseQuery(string(w.Body))
	if err != nil || len(form) == 0 {
		return nil
	}
	obj = map[string]any{}
	for k := range form {
		obj[k] = form.Get(k)
	}
	return obj
}

// Signatures verifies webhooks against the configured secrets.
type Signatures struct {
	configure []func(cfg *Config)
	config    Config
}

// New returns the package. configure runs after the env vars.
func New(configure ...func(cfg *Config)) *Signatures {
	cfg := DefaultConfig()
	for _, c := range configure {
		c(&cfg)
	}
	return &Signatures{configure: configure, config: cfg}
}

// WithConfig returns a verifier for cfg (for use without registering the package).
func WithConfig(cfg Config) *Signatures { return &Signatures{config: cfg} }

// Register reads the provider secrets from env.
func (s *Signatures) Register(app *laravel.Registrar) error {
	env := app.Env()
	cfg := DefaultConfig()
	cfg.GitHub = env.String("GITHUB_WEBHOOK_SECRET", "")
	cfg.Mailgun = env.String("WEBHOOK_MAILGUN_SIGNING_KEY", "")
	cfg.Postmark = env.String("WEBHOOK_POSTMARK_BASIC_AUTH", "")
	cfg.Resend = env.String("WEBHOOK_RESEND_SECRET", "")
	cfg.SendGrid = env.String("WEBHOOK_SENDGRID_VERIFICATION_KEY", "")
	cfg.SNS = env.String("WEBHOOK_SNS_TOPIC_ARN", "")
	for _, c := range s.configure {
		c(&cfg)
	}
	s.config = cfg
	app.Services(s)
	return nil
}

// From resolves the registered service.
func From(ctx context.Context) *Signatures { return laravel.ServicesOf[*Signatures](ctx) }

// Verify reports whether w was signed by provider, using the configured secret. An empty secret
// always fails (fail closed). SNS fetches the signing certificate, so ctx must be a framework
// context.
func (s *Signatures) Verify(ctx context.Context, provider Provider, w Webhook) bool {
	return s.VerifyWith(ctx, provider, w, s.config.Secret(provider))
}

// VerifyWith is Verify with an explicit secret.
func (s *Signatures) VerifyWith(ctx context.Context, provider Provider, w Webhook, secret string) bool {
	if secret == "" {
		return false
	}
	switch provider {
	case GitHub:
		return verifyGitHub(w, secret)
	case Mailgun:
		return verifyMailgun(w, secret, s.config.Tolerance)
	case Postmark:
		return verifyPostmark(w, secret)
	case Resend:
		return verifyResend(w, secret, s.config.Tolerance)
	case SendGrid:
		return verifySendGrid(w, secret)
	case SNS:
		return verifySNS(ctx, w, secret, s.config.SNSTolerance)
	}
	return false
}

func fresh(seconds int64, tolerance time.Duration) bool {
	d := time.Since(time.Unix(seconds, 0))
	return d.Abs() <= tolerance
}

func hmacMatches(h func() hash.Hash, key, data, tag []byte) bool {
	mac := hmac.New(h, key)
	mac.Write(data)
	return hmac.Equal(mac.Sum(nil), tag)
}

func verifyGitHub(w Webhook, secret string) bool {
	sig, prefix, h := w.Header.Get("X-Hub-Signature-256"), "sha256=", sha256.New
	if sig == "" {
		sig, prefix, h = w.Header.Get("X-Hub-Signature"), "sha1=", sha1.New
	}
	hexTag, ok := strings.CutPrefix(sig, prefix)
	tag, err := hex.DecodeString(hexTag)
	return ok && err == nil && hmacMatches(h, []byte(secret), w.Body, tag)
}

func scalar(v any) string {
	switch v := v.(type) {
	case string:
		return v
	case json.Number:
		return v.String()
	}
	return ""
}

func verifyMailgun(w Webhook, secret string, tolerance time.Duration) bool {
	input := w.input()
	if input == nil {
		return false
	}
	// Event webhooks nest the fields in signature; legacy routes post them at the top level.
	fields := input
	if nested, ok := input["signature"].(map[string]any); ok {
		fields = nested
	}
	timestamp, token, provided := scalar(fields["timestamp"]), scalar(fields["token"]), scalar(fields["signature"])
	if timestamp == "" || token == "" || provided == "" {
		return false
	}
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || !fresh(seconds, tolerance) {
		return false
	}
	tag, err := hex.DecodeString(provided)
	return err == nil && hmacMatches(sha256.New, []byte(secret), []byte(timestamp+token), tag)
}

func constantEq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func verifyPostmark(w Webhook, secret string) bool {
	user, pass, ok := strings.Cut(secret, ":")
	if !ok || user == "" || pass == "" {
		return false
	}
	givenUser, givenPass, ok := (&http.Request{Header: w.Header}).BasicAuth()
	// Both compared, so timing doesn't tell which one failed.
	userOK, passOK := constantEq(user, givenUser), constantEq(pass, givenPass)
	return ok && givenUser != "" && givenPass != "" && userOK && passOK
}

func verifyResend(w Webhook, secret string, tolerance time.Duration) bool {
	id, timestamp, signatures := w.Header.Get("Svix-Id"), w.Header.Get("Svix-Timestamp"), w.Header.Get("Svix-Signature")
	if id == "" || timestamp == "" || signatures == "" {
		return false
	}
	seconds, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || !fresh(seconds, tolerance) {
		return false
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(secret, "whsec_"))
	if err != nil || len(key) == 0 {
		return false
	}
	signed := append([]byte(id+"."+timestamp+"."), w.Body...)
	// "v1,<base64> v1,<base64>": any entry may match.
	for _, entry := range strings.Split(signatures, " ") {
		if _, value, ok := strings.Cut(entry, ","); ok {
			entry = value
		}
		if tag, err := base64.StdEncoding.DecodeString(entry); err == nil && hmacMatches(sha256.New, key, signed, tag) {
			return true
		}
	}
	return false
}

// publicKey parses a SubjectPublicKeyInfo from PEM or bare base64 DER.
func publicKey(key string) any {
	key = strings.TrimSpace(key)
	var der []byte
	if block, _ := pem.Decode([]byte(key)); block != nil {
		der = block.Bytes
	} else if raw, err := base64.StdEncoding.DecodeString(key); err == nil {
		der = raw
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil
	}
	return pub
}

func verifySendGrid(w Webhook, secret string) bool {
	sig, timestamp := w.Header.Get("X-Twilio-Email-Event-Webhook-Signature"), w.Header.Get("X-Twilio-Email-Event-Webhook-Timestamp")
	if sig == "" || timestamp == "" {
		return false
	}
	pub, ok := publicKey(secret).(*ecdsa.PublicKey)
	signature, err := base64.StdEncoding.DecodeString(sig)
	if !ok || err != nil {
		return false
	}
	digest := sha256.Sum256(append([]byte(timestamp), w.Body...))
	return ecdsa.VerifyASN1(pub, digest[:], signature)
}

// validCertURL accepts https://sns.<region>.amazonaws.com[.cn]/... only.
func validCertURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Port() != "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	region, ok := strings.CutPrefix(host, "sns.")
	if !ok {
		return false
	}
	if r, ok := strings.CutSuffix(region, ".amazonaws.com"); ok {
		region = r
	} else if r, ok := strings.CutSuffix(region, ".amazonaws.com.cn"); ok {
		region = r
	} else {
		return false
	}
	return region != "" && strings.Trim(region, "abcdefghijklmnopqrstuvwxyz0123456789-") == ""
}

// canonical is the string SNS signs, field by field in the documented order.
func canonical(payload map[string]any) (string, bool) {
	var fields []string
	switch payload["Type"] {
	case "Notification":
		fields = []string{"Message", "MessageId", "Timestamp", "TopicArn", "Type"}
		if _, ok := payload["Subject"]; ok {
			fields = []string{"Message", "MessageId", "Subject", "Timestamp", "TopicArn", "Type"}
		}
	case "SubscriptionConfirmation", "UnsubscribeConfirmation":
		fields = []string{"Message", "MessageId", "SubscribeURL", "Timestamp", "Token", "TopicArn", "Type"}
	default:
		return "", false
	}
	var b strings.Builder
	for _, field := range fields {
		value, ok := payload[field].(string)
		if !ok {
			return "", false
		}
		b.WriteString(field + "\n" + value + "\n")
	}
	return b.String(), true
}

func verifySNS(ctx context.Context, w Webhook, topicARN string, tolerance time.Duration) bool {
	payload := w.input()
	text := func(field string) string { s, _ := payload[field].(string); return s }
	for _, field := range []string{"Type", "Signature", "SignatureVersion", "SigningCertURL", "MessageId", "TopicArn", "Timestamp"} {
		if text(field) == "" {
			return false
		}
	}
	// Pin the message to the configured topic.
	if !constantEq(text("TopicArn"), topicARN) {
		return false
	}
	sentAt, err := time.Parse(time.RFC3339, text("Timestamp"))
	if err != nil || !fresh(sentAt.Unix(), tolerance) || !validCertURL(text("SigningCertURL")) {
		return false
	}
	message, ok := canonical(payload)
	signature, err := base64.StdEncoding.DecodeString(text("Signature"))
	if !ok || err != nil {
		return false
	}

	// ponytail: certificate fetched per message; cache it by URL if SNS volume is high.
	res, err := httpclient.Timeout(10*time.Second).Get(ctx, text("SigningCertURL"))
	if err != nil || res.Failed() {
		return false
	}
	block, _ := pem.Decode(res.Body)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok {
		return false
	}
	// SignatureVersion 1 = SHA1, 2 = SHA256.
	if text("SignatureVersion") == "2" {
		digest := sha256.Sum256([]byte(message))
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], signature) == nil
	}
	digest := sha1.Sum([]byte(message))
	return rsa.VerifyPKCS1v15(pub, crypto.SHA1, digest[:], signature) == nil
}

// Verify is route middleware: 403 "Invalid webhook signature." unless the request is signed by
// Provider. The handler can still read the body.
//
//	route.Post("/webhooks/github", hook).Middleware(webhooksignatures.Verify{Provider: webhooksignatures.GitHub})
type Verify struct{ Provider Provider }

// Handle verifies the request.
func (v Verify) Handle(r *web.Request, next web.Next) *web.Response {
	body, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, MaxBody))
	if err != nil {
		return web.Abort(http.StatusRequestEntityTooLarge)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if !From(r).Verify(r, v.Provider, Webhook{Header: r.Header, Body: body}) {
		return web.Fail(&web.Error{Status: http.StatusForbidden, Message: "Invalid webhook signature."})
	}
	return next(r)
}
