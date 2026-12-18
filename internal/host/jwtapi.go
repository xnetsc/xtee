package host

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/rqlite/rqlite/v10/internal/oidckms"
	"github.com/rqlite/rqlite/v10/pluginapi"
)

// The JWT interface suite's host side: one implementation
// behind both bindings (the C callbacks in plugin.go and the
// Framework methods in goplugin.go), over the oidckms Service
// Run installs when the feature is configured. The suite is
// purely local (see the suite's contract comments): these
// helpers read cluster state and sign; they perform no
// network action and call nothing back into the business
// library, so they are safe from inside event callbacks.

var errJWTNotConfigured = errors.New("the JWT interface suite is unavailable: the OIDC issuer feature is not configured on this node (RATLS_OIDC_KMS is off)")

func jwtCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 30*time.Second)
}

// jwtStatus answers the suite's status entry. It answers even
// when the feature is not configured — with configured:false —
// because asking is how a plugin learns the suite is absent.
func jwtStatus() (*oidckms.Status, error) {
	svc := frameworkServices.jwt
	if svc == nil {
		return &oidckms.Status{
			Configured: false,
			Detail:     "the OIDC issuer feature is not configured on this node (RATLS_OIDC_KMS is off)",
		}, nil
	}
	ctx, cancel := jwtCtx()
	defer cancel()
	return svc.Status(ctx)
}

func jwtStatusJSON() (string, error) {
	st, err := jwtStatus()
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(st)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func jwtStatusTyped() (*pluginapi.JWTStatus, error) {
	st, err := jwtStatus()
	if err != nil {
		return nil, err
	}
	return &pluginapi.JWTStatus{
		Configured:  st.Configured,
		Ready:       st.Ready,
		Cloud:       st.Cloud,
		Issuer:      st.Issuer,
		KID:         st.KID,
		ProviderARN: st.ProviderARN,
		RoleARN:     st.RoleARN,
		Detail:      st.Detail,
	}, nil
}

func jwtIssue(cloud, audience string) (string, error) {
	svc := frameworkServices.jwt
	if svc == nil {
		return "", errJWTNotConfigured
	}
	ctx, cancel := jwtCtx()
	defer cancel()
	return svc.Issue(ctx, cloud, audience)
}

func jwtIssuerInfo() ([]byte, error) {
	svc := frameworkServices.jwt
	if svc == nil {
		return nil, errJWTNotConfigured
	}
	ctx, cancel := jwtCtx()
	defer cancel()
	return svc.IssuerInfo(ctx)
}
