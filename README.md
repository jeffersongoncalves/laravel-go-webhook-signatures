![Laravel Go Webhook Signatures](banners/laravel-go-webhook-signatures.png)

# Laravel Go Webhook Signatures

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-go-webhook-signatures?style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-webhook-signatures/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-go-webhook-signatures/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-go-webhook-signatures/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-go-webhook-signatures?style=flat-square)](LICENSE.md)

Webhook signature verification for [Laravel for Go](https://go.laravel.com): GitHub, Mailgun, Postmark, Resend (Svix), SendGrid and AWS SNS, either directly or with a route middleware that answers `403` when the signature doesn't hold.

Go port of [jeffersongoncalves/laravel-webhook-signatures](https://github.com/jeffersongoncalves/laravel-webhook-signatures). Standard library crypto only. An empty secret always fails (fail closed).

> Laravel for Go is in beta (0.x). This module follows it and may break with it until 1.0.

## Installation

```bash
go get github.com/jeffersongoncalves/laravel-go-webhook-signatures
```

```go
import ws "github.com/jeffersongoncalves/laravel-go-webhook-signatures"

laravel.Options{
	Packages: []laravel.Package{ws.New()},
}
```

## Configuration

| Env | Provider | Secret |
|---|---|---|
| `GITHUB_WEBHOOK_SECRET` | `ws.GitHub` | Webhook secret (`X-Hub-Signature-256`, or legacy `X-Hub-Signature`) |
| `WEBHOOK_MAILGUN_SIGNING_KEY` | `ws.Mailgun` | Signing key (nested event or legacy form fields) |
| `WEBHOOK_POSTMARK_BASIC_AUTH` | `ws.Postmark` | `user:password` of the webhook's basic auth |
| `WEBHOOK_RESEND_SECRET` | `ws.Resend` | Svix signing secret (`whsec_...`) |
| `WEBHOOK_SENDGRID_VERIFICATION_KEY` | `ws.SendGrid` | ECDSA verification key (base64 DER or PEM) |
| `WEBHOOK_SNS_TOPIC_ARN` | `ws.SNS` | Expected `TopicArn` |

Timestamped providers (Mailgun, Resend) accept 5 minutes of drift, SNS 1 hour (`Config.Tolerance`, `Config.SNSTolerance`). SNS only fetches its certificate from `https://sns.<region>.amazonaws.com[.cn]`, after the topic, timestamp and fields check out.

## Usage

Middleware, on routes without CSRF (`Bare`):

```go
Bare: func(route *routing.Router, _ *config.Config) {
	route.Post("/webhooks/github", githubWebhook).Middleware(ws.Verify{Provider: ws.GitHub})
},
```

The handler still reads the body. Directly:

```go
ok := ws.From(r).Verify(r, ws.Mailgun, ws.Webhook{Header: r.Header, Body: body})
ok = ws.From(r).VerifyWith(r, ws.GitHub, webhook, otherSecret)
provider, err := ws.ParseProvider("sendgrid")
```

## Testing

```bash
go test ./...
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).
