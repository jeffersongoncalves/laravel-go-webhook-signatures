package webhooksignatures_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"hash"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/httpclienttest"
	"go.laravel.com/laraveltest"
	"go.laravel.com/routing"
	"go.laravel.com/web"

	ws "github.com/jeffersongoncalves/laravel-go-webhook-signatures"
)

func mac(h func() hash.Hash, key, data []byte) []byte {
	m := hmac.New(h, key)
	m.Write(data)
	return m.Sum(nil)
}

func now() string { return strconv.FormatInt(time.Now().Unix(), 10) }

func header(pairs ...string) http.Header {
	h := http.Header{}
	for i := 0; i < len(pairs); i += 2 {
		h.Set(pairs[i], pairs[i+1])
	}
	return h
}

func newApp(t *testing.T) *laraveltest.Client {
	t.Helper()
	return laraveltest.New(t, laravel.Options{
		Packages: []laravel.Package{ws.New()},
		Routes: laravel.Routes{Bare: func(route *routing.Router, _ *config.Config) {
			route.Post("/hook", func(r *web.Request) *web.Response {
				body, _ := io.ReadAll(r.Body)
				return web.Text(string(body))
			}).Middleware(ws.Verify{Provider: ws.GitHub})
		}},
	}, laraveltest.Env(map[string]string{
		"GITHUB_WEBHOOK_SECRET":       "gh",
		"WEBHOOK_MAILGUN_SIGNING_KEY": "mg",
		"WEBHOOK_POSTMARK_BASIC_AUTH": "user:pass",
		"WEBHOOK_RESEND_SECRET":       "whsec_" + base64.StdEncoding.EncodeToString([]byte("resend-key")),
		"WEBHOOK_SNS_TOPIC_ARN":       "arn:aws:sns:us-east-1:1:topic",
	}))
}

func TestGitHubAndMailgunHMAC(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	sig := ws.From(ctx)
	body := []byte(`{"zen":"hi"}`)
	good := header("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac(sha256.New, []byte("gh"), body)))
	if !sig.Verify(ctx, ws.GitHub, ws.Webhook{Header: good, Body: body}) {
		t.Error("github sha256 rejected")
	}
	legacy := header("X-Hub-Signature", "sha1="+hex.EncodeToString(mac(sha1.New, []byte("gh"), body)))
	if !sig.Verify(ctx, ws.GitHub, ws.Webhook{Header: legacy, Body: body}) {
		t.Error("github sha1 rejected")
	}
	if sig.Verify(ctx, ws.GitHub, ws.Webhook{Header: good, Body: []byte("{}")}) {
		t.Error("tampered body accepted")
	}
	if ws.WithConfig(ws.DefaultConfig()).Verify(ctx, ws.GitHub, ws.Webhook{Header: good, Body: body}) {
		t.Error("an empty secret should fail closed")
	}

	ts := now()
	mg := hex.EncodeToString(mac(sha256.New, []byte("mg"), []byte(ts+"tok")))
	nested, _ := json.Marshal(map[string]any{"signature": map[string]any{"timestamp": json.Number(ts), "token": "tok", "signature": mg}})
	if !sig.Verify(ctx, ws.Mailgun, ws.Webhook{Body: nested}) {
		t.Error("mailgun nested rejected")
	}
	if !sig.Verify(ctx, ws.Mailgun, ws.Webhook{Body: []byte("timestamp=" + ts + "&token=tok&signature=" + mg)}) {
		t.Error("mailgun form rejected")
	}
	old := hex.EncodeToString(mac(sha256.New, []byte("mg"), []byte("1000tok")))
	if sig.Verify(ctx, ws.Mailgun, ws.Webhook{Body: []byte("timestamp=1000&token=tok&signature=" + old)}) {
		t.Error("stale mailgun accepted")
	}
}

func TestPostmarkResendAndSendGrid(t *testing.T) {
	client := newApp(t)
	ctx := client.Context()
	sig := ws.From(ctx)
	basic := func(creds string) http.Header {
		return header("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(creds)))
	}
	if !sig.Verify(ctx, ws.Postmark, ws.Webhook{Header: basic("user:pass")}) {
		t.Error("postmark rejected")
	}
	if sig.Verify(ctx, ws.Postmark, ws.Webhook{Header: basic("user:nope")}) {
		t.Error("wrong postmark password accepted")
	}

	body := []byte(`{"type":"email.sent"}`)
	ts := now()
	tag := base64.StdEncoding.EncodeToString(mac(sha256.New, []byte("resend-key"), append([]byte("msg_1."+ts+"."), body...)))
	svix := header("Svix-Id", "msg_1", "Svix-Timestamp", ts, "Svix-Signature", "v1,bogus v1,"+tag)
	if !sig.Verify(ctx, ws.Resend, ws.Webhook{Header: svix, Body: body}) {
		t.Error("resend rejected")
	}

	// SendGrid: ECDSA P-256; the secret is the base64 SubjectPublicKeyInfo DER.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	digest := sha256.Sum256(append([]byte(ts), body...))
	signature, _ := ecdsa.SignASN1(rand.Reader, key, digest[:])
	grid := header("X-Twilio-Email-Event-Webhook-Signature", base64.StdEncoding.EncodeToString(signature),
		"X-Twilio-Email-Event-Webhook-Timestamp", ts)
	secret := base64.StdEncoding.EncodeToString(der)
	if !sig.VerifyWith(ctx, ws.SendGrid, ws.Webhook{Header: grid, Body: body}, secret) {
		t.Error("sendgrid rejected")
	}
	if sig.VerifyWith(ctx, ws.SendGrid, ws.Webhook{Header: grid, Body: []byte("x")}, secret) {
		t.Error("tampered sendgrid accepted")
	}
}

func TestSNSRejectsBeforeFetching(t *testing.T) {
	client := newApp(t)
	fake := httpclienttest.New(client)
	fake.Respond("*", httpclienttest.Text("not a certificate"))
	ctx := client.Context()
	sig := ws.From(ctx)
	message := func(arn, cert string) []byte {
		b, _ := json.Marshal(map[string]string{
			"Type": "Notification", "MessageId": "m1", "TopicArn": arn, "Message": "hi",
			"Timestamp": time.Now().UTC().Format(time.RFC3339), "SignatureVersion": "1",
			"Signature": base64.StdEncoding.EncodeToString([]byte("sig")), "SigningCertURL": cert,
		})
		return b
	}
	aws := "https://sns.us-east-1.amazonaws.com/cert.pem"
	if sig.Verify(ctx, ws.SNS, ws.Webhook{Body: message("arn:aws:sns:us-east-1:1:other", aws)}) {
		t.Error("other topic accepted")
	}
	if sig.Verify(ctx, ws.SNS, ws.Webhook{Body: message("arn:aws:sns:us-east-1:1:topic", "https://evil.test/cert.pem")}) {
		t.Error("foreign certificate accepted")
	}
	if len(fake.Sent()) != 0 {
		t.Fatalf("fetched a certificate: %v", fake.Sent())
	}
	if sig.Verify(ctx, ws.SNS, ws.Webhook{Body: message("arn:aws:sns:us-east-1:1:topic", aws)}) {
		t.Error("bad certificate accepted")
	}
	if sent := fake.Sent(); len(sent) != 1 || sent[0].URL != aws {
		t.Errorf("certificate fetch = %v", sent)
	}
}

func TestMiddlewareGuardsRoutes(t *testing.T) {
	client := newApp(t)
	body := `{"action":"opened"}`
	post := func(signature string) (int, string) {
		req := httptest.NewRequest(http.MethodPost, "/hook", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Hub-Signature-256", signature)
		res := client.Do(req)
		return res.Status, res.Body
	}
	if status, got := post("sha256=" + hex.EncodeToString(mac(sha256.New, []byte("gh"), []byte(body)))); status != 200 || got != body {
		t.Errorf("signed = %d %q", status, got)
	}
	if status, _ := post("sha256=00"); status != 403 {
		t.Errorf("unsigned = %d", status)
	}
}

func TestParseProvider(t *testing.T) {
	if p, err := ws.ParseProvider("GitHub"); err != nil || p != ws.GitHub {
		t.Errorf("github = %v %v", p, err)
	}
	if _, err := ws.ParseProvider("stripe"); err == nil {
		t.Error("stripe accepted")
	}
}
