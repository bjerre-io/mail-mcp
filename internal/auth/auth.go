// Package auth checks the caller's Rauthy access token, behind the api-auth Worker, which
// has checked it before. Every check has to pass: signature against Rauthy's keys,
// issuer, expiry, type, audience (this server's URL, RFC 8707), and then the group and
// the person. The mailbox is one person's, so the group alone is not enough.
package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"github.com/MicahParks/keyfunc/v3"
	"github.com/golang-jwt/jwt/v5"
	mcpauth "github.com/modelcontextprotocol/go-sdk/auth"
)

// Leeway is how far the clocks may be apart.
const Leeway = 60 * time.Second

type Config struct {
	Issuer   string   // as it stands in the tokens
	JWKSURL  string   // the issuer's keys
	Audience string   // this server's public URL
	Groups   []string // one of them is needed
	Subjects []string // and to be one of these people, by the token's sub
}

type claims struct {
	jwt.RegisteredClaims
	Typ    string   `json:"typ"`
	Groups []string `json:"groups"`
}

type Verifier struct {
	cfg  Config
	keys jwt.Keyfunc
	log  *slog.Logger
}

// New fetches the issuer's keys in the background and again when a token names an unknown
// one. It doesn't fail when the issuer is away: until its keys are there, no token
// passes. keys is for tests; nil means JWKSURL.
func New(ctx context.Context, cfg Config, keys jwt.Keyfunc, log *slog.Logger) (*Verifier, error) {
	for name, missing := range map[string]bool{
		"issuer": cfg.Issuer == "", "audience": cfg.Audience == "",
		"groups": len(cfg.Groups) == 0, "subjects": len(cfg.Subjects) == 0,
	} {
		if missing {
			return nil, fmt.Errorf("sign-in: no %s set", name)
		}
	}
	if keys == nil {
		kf, err := keyfunc.NewDefaultCtx(ctx, []string{cfg.JWKSURL})
		if err != nil {
			return nil, fmt.Errorf("the issuer's keys: %w", err)
		}
		keys = kf.Keyfunc
	}
	return &Verifier{cfg, keys, log}, nil
}

// parse returns the token's claims if it is a valid one for this server, whoever's it is.
func (v *Verifier) parse(token string) (*claims, error) {
	var c claims
	_, err := jwt.ParseWithClaims(token, &c, v.keys,
		jwt.WithIssuer(v.cfg.Issuer),
		jwt.WithAudience(v.cfg.Audience),
		jwt.WithLeeway(Leeway),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA"}),
	)
	if err != nil {
		return nil, err
	}
	if c.Typ != "Bearer" {
		return nil, errors.New("not an access token") // an ID token, say
	}
	if c.Subject == "" {
		return nil, errors.New("not a person's token")
	}
	return &c, nil
}

// refusal says why a valid token's holder may not read the mailbox; "": they may.
func (v *Verifier) refusal(c *claims) string {
	if !slices.ContainsFunc(c.Groups, func(g string) bool { return slices.Contains(v.cfg.Groups, g) }) {
		return "not in the group"
	}
	if !slices.Contains(v.cfg.Subjects, c.Subject) {
		return "another person"
	}
	return ""
}

// Middleware answers 401, naming the metadata a client signs in with, for a missing or
// invalid token, and 403 for a valid one of somebody who may not read the mailbox.
func (v *Verifier) Middleware(metadataURL string) func(http.Handler) http.Handler {
	verify := func(_ context.Context, token string, _ *http.Request) (*mcpauth.TokenInfo, error) {
		c, err := v.parse(token)
		if err != nil {
			return nil, fmt.Errorf("%w: rejected", mcpauth.ErrInvalidToken) // not why
		}
		return &mcpauth.TokenInfo{
			UserID:     c.Subject,
			Expiration: c.ExpiresAt.Time,
			Extra:      map[string]any{"claims": c},
		}, nil
	}
	bearer := mcpauth.RequireBearerToken(verify, &mcpauth.RequireBearerTokenOptions{
		ResourceMetadataURL: metadataURL,
		ClockSkew:           Leeway,
	})
	return func(next http.Handler) http.Handler {
		return bearer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, ok := mcpauth.TokenInfoFromContext(r.Context()).Extra["claims"].(*claims)
			why := "no claims"
			if ok {
				why = v.refusal(c)
			}
			if why != "" {
				v.log.Warn("mcp: refused", "why", why)
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error="insufficient_scope", resource_metadata=%q`, metadataURL))
				http.Error(w, "not allowed", http.StatusForbidden)
				return
			}
			next.ServeHTTP(w, r)
		}))
	}
}
