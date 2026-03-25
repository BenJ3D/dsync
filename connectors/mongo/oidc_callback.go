package mongo

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"go.mongodb.org/mongo-driver/mongo/options"
	"go.mongodb.org/mongo-driver/x/mongo/driver/connstring"
)

var deviceCredCache sync.Map

const (
	minimumOIDCInteractiveConnectTimeout = 5 * time.Minute
	minimumOIDCInteractivePingTimeout    = 5 * time.Minute
)

func ApplyOIDCInteractiveTimeoutFloor(connectionString string, connectTimeout *time.Duration, pingTimeout *time.Duration) error {
	enabled, err := IsOIDCConnectionStringEnabled(connectionString)
	if err != nil {
		return err
	}
	if !enabled {
		return nil
	}

	if *connectTimeout < minimumOIDCInteractiveConnectTimeout {
		*connectTimeout = minimumOIDCInteractiveConnectTimeout
	}
	if *pingTimeout < minimumOIDCInteractivePingTimeout {
		*pingTimeout = minimumOIDCInteractivePingTimeout
	}

	return nil
}

func ApplyOIDCCallbackIfNeeded(clientOptions *options.ClientOptions, connectionString string) error {
	enabled, err := IsOIDCConnectionStringEnabled(connectionString)
	if err != nil {
		return err
	}
	if !enabled {
		return nil
	}

	cs, err := connstring.ParseAndValidate(connectionString)
	if err != nil {
		return fmt.Errorf("invalid MongoDB OIDC connection string: %w", err)
	}

	cred := options.Credential{
		AuthMechanism:           cs.AuthMechanism,
		AuthMechanismProperties: cs.AuthMechanismProperties,
		AuthSource:              cs.AuthSource,
		OIDCHumanCallback:       azureOIDCHumanCallback,
	}

	if cred.AuthSource == "" {
		cred.AuthSource = "$external"
	}

	if cs.Username != "" {
		cred.Username = cs.Username
	}

	clientOptions.SetAuth(cred)
	return nil
}

func azureOIDCHumanCallback(ctx context.Context, args *options.OIDCArgs) (*options.OIDCCredential, error) {
	if args == nil || args.IDPInfo == nil {
		return nil, fmt.Errorf("missing OIDC IDP information from server")
	}

	clientID := strings.TrimSpace(args.IDPInfo.ClientID)
	if clientID == "" {
		return nil, fmt.Errorf("missing OIDC client id from server IDP metadata")
	}

	tenantID := tenantIDFromIssuer(args.IDPInfo.Issuer)
	if tenantID == "" {
		tenantID = strings.TrimSpace(os.Getenv("AZURE_TENANT_ID"))
	}
	if tenantID == "" {
		tenantID = "organizations"
	}

	scopes := slicesWithoutEmpty(args.IDPInfo.RequestScopes)
	if len(scopes) == 0 {
		return nil, fmt.Errorf("missing OIDC scopes from server IDP metadata")
	}

	tokenScopes := azureTokenScopesFromRequestScopes(scopes)
	if len(tokenScopes) == 0 {
		return nil, fmt.Errorf("missing Azure resource scope for OIDC token acquisition (all provided scopes were identity scopes: %s)", strings.Join(scopes, ","))
	}

	cacheKey := fmt.Sprintf("%s|%s|%s", tenantID, clientID, strings.Join(tokenScopes, ","))
	credentialAny, ok := deviceCredCache.Load(cacheKey)
	if !ok {
		deviceCred, err := azidentity.NewDeviceCodeCredential(&azidentity.DeviceCodeCredentialOptions{
			ClientID: clientID,
			TenantID: tenantID,
			UserPrompt: func(ctx context.Context, message azidentity.DeviceCodeMessage) error {
				fmt.Fprintln(os.Stderr, message.Message)
				return nil
			},
		})
		if err != nil {
			return nil, fmt.Errorf("unable to initialize Azure device code credential: %w", err)
		}
		credentialAny, _ = deviceCredCache.LoadOrStore(cacheKey, deviceCred)
	}

	deviceCred, ok := credentialAny.(*azidentity.DeviceCodeCredential)
	if !ok {
		return nil, fmt.Errorf("internal error: unexpected credential cache type")
	}

	token, err := deviceCred.GetToken(ctx, policy.TokenRequestOptions{Scopes: tokenScopes})
	if err != nil {
		return nil, fmt.Errorf("unable to acquire Azure OIDC token via device code flow: %w", err)
	}

	expiresAt := token.ExpiresOn
	return &options.OIDCCredential{AccessToken: token.Token, ExpiresAt: &expiresAt}, nil
}

func tenantIDFromIssuer(issuer string) string {
	u, err := url.Parse(issuer)
	if err != nil {
		return ""
	}
	path := strings.Trim(u.Path, "/")
	if path == "" {
		return ""
	}
	parts := strings.Split(path, "/")
	if len(parts) == 0 {
		return ""
	}
	return strings.TrimSpace(parts[0])
}

func slicesWithoutEmpty(values []string) []string {
	res := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v != "" {
			res = append(res, v)
		}
	}
	return res
}

func azureTokenScopesFromRequestScopes(scopes []string) []string {
	identityScopes := map[string]struct{}{
		"offline_access": {},
		"openid":         {},
		"profile":        {},
		"email":          {},
	}

	res := make([]string, 0, len(scopes))
	for _, s := range scopes {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, found := identityScopes[strings.ToLower(s)]; found {
			continue
		}
		res = append(res, s)
	}

	return res
}

var _ azcore.TokenCredential = (*azidentity.DeviceCodeCredential)(nil)
