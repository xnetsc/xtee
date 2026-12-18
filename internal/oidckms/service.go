package oidckms

import (
	"context"
	"fmt"
)

// This file is the plugin-facing half of the feature: the JWT
// interface suite. The host's whole part in this feature is
// three things (user ruling, 2026-12-17, the controlling
// list): it provides the documents an identity provider must
// provide, for registration; it signs locally and returns the
// JWT; and it maintains the keys and certificates signing
// requires. What a plugin does with a token after issuance is
// not the host's concern: exchanging it for STS credentials,
// calling KMS, using keys — all the plugin's own work, done
// through the framework's generic HTTP callback. Verification
// is likewise not a host function: whoever holds the JWKS
// verifies with it themselves, so the suite has no verify
// entry. The suite is purely local and performs no network
// action at all.
//
// The signing key never leaves the host. The plugin receives
// tokens and documents, never key material.

// Service is the host-side object behind the suite. The host
// constructs it only when the feature is configured; the
// unconfigured node's callbacks answer from the absence of a
// Service, with an explicit refusal, not a silent no-op.
type Service struct {
	cfg    *Config
	issuer *Issuer
}

func NewService(cfg *Config, issuer *Issuer) *Service {
	return &Service{cfg: cfg, issuer: issuer}
}

// Status is the suite's status answer: whether the feature is
// configured and ready, which cloud the issuer is registered
// with, and the registered values a plugin needs to run its
// own exchange (the provider and role ARNs the operator fed
// back after registration, surfaced here and in the issuer
// information). It is the JSON shape both bindings return for
// the status entry (the C form as text, the Go form as this
// struct).
type Status struct {
	Configured  bool   `json:"configured"`
	Ready       bool   `json:"ready"`
	Cloud       string `json:"cloud"`
	Issuer      string `json:"issuer"`
	KID         string `json:"kid,omitempty"`
	ProviderARN string `json:"provider_arn,omitempty"`
	RoleARN     string `json:"role_arn,omitempty"`
	Detail      string `json:"detail,omitempty"`
}

// Status reports the standing state, read live: configured is
// always true on a constructed Service (the host builds one
// only for a configured feature); ready means the signing key
// exists, so tokens can be issued and verified.
func (s *Service) Status(ctx context.Context) (*Status, error) {
	st := &Status{
		Configured:  true,
		Cloud:       "aliyun",
		Issuer:      s.cfg.IssuerURL,
		ProviderARN: s.cfg.ProviderARN,
		RoleARN:     s.cfg.RoleARN,
	}
	ks, err := s.issuer.KeyState(ctx)
	if err != nil {
		return nil, err
	}
	if ks.Exists {
		st.Ready = true
		st.KID = ks.KID
	} else {
		st.Detail = "the issuer signing key has not been created yet; the leader creates it as cluster state"
	}
	return st, nil
}

// Issue mints a fresh token, locally, for the named cloud and
// audience. Both clouds registered this issuer with the same
// issuer, audience and subject values, so the cloud parameter
// selects the registration the token is for without changing
// its claims today; it is part of the suite's shape so a
// future per-cloud audience has its place. The audience
// parameter, when given, must be the registered client ID:
// the role trust policies pin the audience, and minting for an
// unregistered audience would produce a token no registered
// role accepts, so it is refused by name instead.
func (s *Service) Issue(ctx context.Context, cloud, audience string) (string, error) {
	switch cloud {
	case "", "aliyun", "aws":
	default:
		return "", fmt.Errorf("unknown cloud %q: this issuer is registered with aliyun and aws", cloud)
	}
	if audience != "" && audience != s.cfg.ClientID {
		return "", fmt.Errorf("audience %q is not the registered client ID %q: tokens are minted for the registered audience only, because the role trust policies pin it", audience, s.cfg.ClientID)
	}
	return s.issuer.Mint(ctx)
}

// IssuerInfo returns the registration information document:
// the same render, from the same source, as the node's
// registration endpoint, its startup print and its publish
// directory files.
func (s *Service) IssuerInfo(ctx context.Context) ([]byte, error) {
	return s.issuer.Registration(ctx)
}
