package mongo

import (
	"testing"
	"time"

	"go.mongodb.org/mongo-driver/mongo/options"
)

func TestTenantIDFromIssuer(t *testing.T) {
	tests := []struct {
		issuer string
		want   string
	}{
		{issuer: "https://login.microsoftonline.com/contoso-tenant-id/v2.0", want: "contoso-tenant-id"},
		{issuer: "https://example.invalid", want: ""},
		{issuer: "", want: ""},
	}

	for _, tt := range tests {
		got := tenantIDFromIssuer(tt.issuer)
		if got != tt.want {
			t.Fatalf("tenantIDFromIssuer(%q) = %q, want %q", tt.issuer, got, tt.want)
		}
	}
}

func TestApplyOIDCCallbackIfNeeded(t *testing.T) {
	uri := "mongodb+srv://cluster.example.mongodb.net/test?authSource=%24external&authMechanism=MONGODB-OIDC&maxPoolSize=100"
	opts := options.Client().ApplyURI(uri)

	if err := ApplyOIDCCallbackIfNeeded(opts, uri); err != nil {
		t.Fatalf("ApplyOIDCCallbackIfNeeded returned error: %v", err)
	}

	if opts.Auth == nil {
		t.Fatal("expected auth to be configured")
	}
	if opts.Auth.AuthMechanism != "MONGODB-OIDC" {
		t.Fatalf("expected OIDC auth mechanism, got %q", opts.Auth.AuthMechanism)
	}
	if opts.Auth.OIDCHumanCallback == nil {
		t.Fatal("expected OIDC human callback to be configured")
	}
}

func TestApplyOIDCCallbackIfNeededNoOIDC(t *testing.T) {
	uri := "mongodb://localhost:27017"
	opts := options.Client().ApplyURI(uri)

	if err := ApplyOIDCCallbackIfNeeded(opts, uri); err != nil {
		t.Fatalf("ApplyOIDCCallbackIfNeeded returned error: %v", err)
	}

	if opts.Auth != nil && opts.Auth.OIDCHumanCallback != nil {
		t.Fatal("did not expect OIDC human callback on non-OIDC URI")
	}
}

func TestApplyOIDCInteractiveTimeoutFloor(t *testing.T) {
	uri := "mongodb+srv://cluster.example.mongodb.net/?authMechanism=MONGODB-OIDC&authSource=%24external"
	connectTimeout := 10 * time.Second
	pingTimeout := 2 * time.Second

	if err := ApplyOIDCInteractiveTimeoutFloor(uri, &connectTimeout, &pingTimeout); err != nil {
		t.Fatalf("ApplyOIDCInteractiveTimeoutFloor returned error: %v", err)
	}

	if connectTimeout < minimumOIDCInteractiveConnectTimeout {
		t.Fatalf("expected connect timeout >= %v, got %v", minimumOIDCInteractiveConnectTimeout, connectTimeout)
	}
	if pingTimeout < minimumOIDCInteractivePingTimeout {
		t.Fatalf("expected ping timeout >= %v, got %v", minimumOIDCInteractivePingTimeout, pingTimeout)
	}
	if pingTimeout < 5*time.Minute {
		t.Fatalf("expected ping timeout to allow interactive login, got %v", pingTimeout)
	}
}

func TestApplyOIDCInteractiveTimeoutFloorNoOIDC(t *testing.T) {
	uri := "mongodb://localhost:27017"
	connectTimeout := 10 * time.Second
	pingTimeout := 2 * time.Second

	if err := ApplyOIDCInteractiveTimeoutFloor(uri, &connectTimeout, &pingTimeout); err != nil {
		t.Fatalf("ApplyOIDCInteractiveTimeoutFloor returned error: %v", err)
	}

	if connectTimeout != 10*time.Second {
		t.Fatalf("expected connect timeout unchanged, got %v", connectTimeout)
	}
	if pingTimeout != 2*time.Second {
		t.Fatalf("expected ping timeout unchanged, got %v", pingTimeout)
	}
}

func TestAzureTokenScopesFromRequestScopes(t *testing.T) {
	input := []string{"offline_access", "openid", "profile", "email", "api://atlas-app/.default"}
	got := azureTokenScopesFromRequestScopes(input)
	if len(got) != 1 {
		t.Fatalf("expected one token scope, got %d", len(got))
	}
	if got[0] != "api://atlas-app/.default" {
		t.Fatalf("unexpected token scope: %q", got[0])
	}
}

func TestAzureTokenScopesFromRequestScopesOnlyIdentityScopes(t *testing.T) {
	input := []string{"offline_access", "openid", "profile", "email"}
	got := azureTokenScopesFromRequestScopes(input)
	if len(got) != 0 {
		t.Fatalf("expected no token scopes, got %d", len(got))
	}
}
