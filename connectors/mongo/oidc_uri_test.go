package mongo

import (
	"errors"
	"strings"
	"testing"
)

func TestIsOIDCConnectionStringEnabled(t *testing.T) {
	tests := []struct {
		name    string
		uri     string
		enabled bool
		wantErr bool
	}{
		{
			name:    "non oidc uri",
			uri:     "mongodb://localhost:27017",
			enabled: false,
			wantErr: false,
		},
		{
			name:    "oidc uri",
			uri:     "mongodb://localhost:27017/?authMechanism=MONGODB-OIDC&authSource=%24external",
			enabled: true,
			wantErr: false,
		},
		{
			name:    "invalid oidc uri",
			uri:     "mongodb:///?authMechanism=MONGODB-OIDC",
			enabled: false,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			enabled, err := IsOIDCConnectionStringEnabled(tt.uri)
			if (err != nil) != tt.wantErr {
				t.Fatalf("unexpected err state: %v", err)
			}
			if enabled != tt.enabled {
				t.Fatalf("expected enabled=%v, got %v", tt.enabled, enabled)
			}
		})
	}
}

func TestValidateOIDCConnectionStringForFlavor(t *testing.T) {
	if err := ValidateOIDCConnectionStringForFlavor("mongodb://user:pass@x.mongo.cosmos.azure.com:10255/?authMechanism=MONGODB-OIDC"); err == nil {
		t.Fatal("expected error for Cosmos RU with OIDC")
	}

	if err := ValidateOIDCConnectionStringForFlavor("mongodb://localhost:27017/?authMechanism=MONGODB-OIDC"); err != nil {
		t.Fatalf("expected no error for MongoDB OIDC URI, got %v", err)
	}
}

func TestWrapOIDCConnectionError(t *testing.T) {
	baseErr := errors.New("dial failed")

	nonOIDCErr := WrapOIDCConnectionError("mongodb://localhost:27017", baseErr)
	if !errors.Is(nonOIDCErr, baseErr) {
		t.Fatal("expected non OIDC path to preserve original error")
	}

	oidcErr := WrapOIDCConnectionError("mongodb://localhost:27017/?authMechanism=MONGODB-OIDC", baseErr)
	if oidcErr == nil {
		t.Fatal("expected wrapped error")
	}
	if !strings.Contains(oidcErr.Error(), "MongoDB OIDC connection failed") {
		t.Fatalf("expected OIDC hint in error, got %v", oidcErr)
	}
}
