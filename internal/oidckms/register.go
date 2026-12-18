package oidckms

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

// This file renders the registration information: everything an
// operator needs to register this issuer with Alibaba Cloud RAM
// and with AWS IAM, and to walk the rest of the chain from
// registration to first key use (user rulings, 2026-12-17).
//
// The information is organized per cloud (user ruling): an
// Alibaba Cloud set and an AWS set, each complete and
// self-contained — an operator handling one cloud copies only
// that set and never has to assemble anything from the other.
// The two publishable documents (discovery and JWKS) are one
// issuer's protocol documents, identical for both clouds, and
// each set carries its own full copy under its own cloud's
// file name; the real per-cloud differences are the
// registration forms, the fingerprint selections, and the
// policy dialects, and those are fully separate.
//
// One render feeds every surface, so the surfaces cannot
// drift: the registration endpoint returns one JSON document
// whose two top-level sections are the two sets; the startup
// print shows each set as its own clearly delimited block; and
// the publish directory holds one file per set plus the two
// documents under each cloud's names — every file's bytes are
// the corresponding render's bytes. The document bytes embedded
// in a set, served by the document endpoints, and written to
// the document files are one and the same render.
//
// Nothing in the registration information is secret: it carries
// public issuer values, public key material, certificate
// fingerprints, and policy documents. Private keys, ClientKey
// material, and STS credentials never appear in it.

// TLSChain is the certificate chain the static hosting at the
// issuer address serves, leaf first, loaded from the PEM file
// the configuration names. The clouds' fingerprint registrations
// are computed from it; it is an input the operator supplies
// (the certificate for the issuer address is issued and renewed
// outside the node), and it is also the yardstick for the
// open verification items recorded in Segment 27.
type TLSChain struct {
	Certs []*x509.Certificate // leaf first
}

// LoadTLSChain reads and parses the PEM chain at path.
func LoadTLSChain(path string) (*TLSChain, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read the issuer TLS chain file: %w; RATLS_OIDC_TLS_CHAIN must name a PEM file holding the certificate chain served at the issuer address, leaf first", err)
	}
	chain := &TLSChain{}
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse a certificate in the issuer TLS chain file %s: %w", path, err)
		}
		chain.Certs = append(chain.Certs, cert)
	}
	if len(chain.Certs) == 0 {
		return nil, fmt.Errorf("the issuer TLS chain file %s holds no certificates; it must hold the chain served at the issuer address, leaf first, in PEM form", path)
	}
	return chain, nil
}

func sha1Hex(cert *x509.Certificate, upper bool) string {
	sum := sha1.Sum(cert.Raw)
	if upper {
		return fmt.Sprintf("%X", sum)
	}
	return fmt.Sprintf("%x", sum)
}

// aliyunFingerprints returns the fingerprint list for RAM's
// CreateOIDCProvider: the SHA-1 fingerprint of every non-leaf
// certificate in the chain (the CA certificates), uppercase
// hexadecimal without separators. A chain of a single
// (self-signed) certificate contributes that certificate
// itself, there being no CA certificate above it.
func (c *TLSChain) aliyunFingerprints() []string {
	src := c.Certs
	if len(src) > 1 {
		src = src[1:]
	}
	out := make([]string, 0, len(src))
	for _, cert := range src {
		out = append(out, sha1Hex(cert, true))
	}
	return out
}

// awsThumbprints returns the thumbprint list for IAM's
// CreateOpenIDConnectProvider: the SHA-1 thumbprint of the
// topmost certificate in the chain (the last one served),
// lowercase hexadecimal, 40 characters.
func (c *TLSChain) awsThumbprints() []string {
	return []string{sha1Hex(c.Certs[len(c.Certs)-1], false)}
}

// KeyState is the live signing-key state the registration
// information reports.
type KeyState struct {
	Exists bool
	KID    string
}

// registrationSet is one cloud's complete registration set.
// The two sets share the issuer values and the two documents
// and differ in everything the two clouds' flows actually
// differ in.
type registrationSet struct {
	Cloud           string          `json:"cloud"` // "aliyun" or "aws"
	Title           string          `json:"title"`
	Scope           string          `json:"scope"`
	ContainsSecrets bool            `json:"contains_secrets"`
	GeneratedFrom   string          `json:"generated_from"`
	Surfaces        string          `json:"surfaces"`
	Issuer          regIssuer       `json:"issuer"`
	SigningKey      regSigningKey   `json:"signing_key"`
	Fingerprints    regFingerprints `json:"fingerprints"`
	Registration    map[string]any  `json:"registration"`
	Role            map[string]any  `json:"role"`
	Documents       []regDocument   `json:"documents"`
	Feedback        []regFeedback   `json:"values_the_cloud_hands_back"`
	Runbook         []regStep       `json:"runbook"`
}

type regIssuer struct {
	IssuerURL            string `json:"issuer_url"`
	ClientID             string `json:"client_id"`
	Subject              string `json:"subject"`
	SigningAlgorithm     string `json:"signing_algorithm"`
	TokenLifetimeSeconds int    `json:"token_lifetime_seconds"`
	DiscoveryURL         string `json:"discovery_url"`
	JWKSURL              string `json:"jwks_uri"`
}

type regSigningKey struct {
	Status    string `json:"status"`
	KID       string `json:"kid,omitempty"`
	Algorithm string `json:"algorithm"`
}

type regFingerprints struct {
	Form      string         `json:"form"`
	Values    []string       `json:"values"`
	Method    string         `json:"method"`
	Reproduce string         `json:"reproduce_with"`
	Chain     []regCertEntry `json:"chain_leaf_first"`
}

type regCertEntry struct {
	Position        int    `json:"position"` // 0 is the leaf
	Subject         string `json:"subject"`
	Issuer          string `json:"issuer"`
	SerialNumber    string `json:"serial_number"`
	NotAfter        string `json:"not_after"`
	SHA1Fingerprint string `json:"sha1_fingerprint"`
}

type regDocument struct {
	Kind        string `json:"kind"` // "openid_configuration" or "jwks"
	FileName    string `json:"file_name"`
	PublishURL  string `json:"publish_url"`
	ContentType string `json:"content_type"`
	Status      string `json:"status"`
	Content     string `json:"content"`
}

type regFeedback struct {
	Value       string `json:"value"`
	ProducedBy  string `json:"produced_by"`
	WhereItGoes string `json:"where_it_goes"`
	Status      string `json:"status"`
}

type regStep struct {
	Step   int    `json:"step"`
	Action string `json:"action"`
	Detail string `json:"detail"`
}

// RenderRegistration renders the full registration document:
// one JSON object whose "aliyun" and "aws" sections are the
// two sets, byte-composed from the two set renders so the
// section bytes inside it are exactly the bytes the startup
// print shows per cloud and the bytes of that cloud's
// registration file.
func RenderRegistration(cfg *Config, chain *TLSChain, ks KeyState, discovery, jwks []byte, generatedFrom string) ([]byte, error) {
	_, _, full, err := renderRegistrationSets(cfg, chain, ks, discovery, jwks, generatedFrom)
	return full, err
}

// renderRegistrationSets renders both sets and the combined
// document from one pass over the inputs.
func renderRegistrationSets(cfg *Config, chain *TLSChain, ks KeyState, discovery, jwks []byte, generatedFrom string) (aliyunSet, awsSet, full []byte, err error) {
	a, err := renderAliyunSet(cfg, chain, ks, discovery, jwks, generatedFrom)
	if err != nil {
		return nil, nil, nil, err
	}
	w, err := renderAWSSet(cfg, chain, ks, discovery, jwks, generatedFrom)
	if err != nil {
		return nil, nil, nil, err
	}
	aBytes, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return nil, nil, nil, err
	}
	wBytes, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return nil, nil, nil, err
	}
	full = []byte("{\n  \"aliyun\": " + string(aBytes) + ",\n  \"aws\": " + string(wBytes) + "\n}")
	return aBytes, wBytes, full, nil
}

func baseSet(cfg *Config, ks KeyState, generatedFrom, cloud, file string) registrationSet {
	set := registrationSet{
		Cloud:           cloud,
		ContainsSecrets: false,
		GeneratedFrom:   generatedFrom,
		Issuer: regIssuer{
			IssuerURL:            cfg.IssuerURL,
			ClientID:             cfg.ClientID,
			Subject:              cfg.Subject,
			SigningAlgorithm:     signingAlgorithm,
			TokenLifetimeSeconds: int(tokenLifetime.Seconds()),
			DiscoveryURL:         cfg.IssuerURL + discoverySuffix,
			JWKSURL:              cfg.IssuerURL + jwksSuffix,
		},
		SigningKey: regSigningKey{Algorithm: signingAlgorithm},
	}
	set.Surfaces = fmt.Sprintf("This %s set is one render with three surfaces, all byte-identical: the node's registration endpoint (path %s on its own listener) returns it as the %q section of one JSON document; the node prints it at every startup as its own block; and the file %s in the publish directory (RATLS_OIDC_PUBLISH_DIR, the node's local allowed area for this feature) holds the same bytes.", cloud, registrationSuffix, cloud, file)
	if ks.Exists {
		set.SigningKey.Status = "created; the cluster's nodes all sign with this one key and serve the same JWKS"
		set.SigningKey.KID = ks.KID
	} else {
		set.SigningKey.Status = "not created yet; the leader creates it as cluster state and it then appears here, in the JWKS, and in the publish directory without any operator action"
	}
	return set
}

func chainEntries(chain *TLSChain) []regCertEntry {
	out := make([]regCertEntry, 0, len(chain.Certs))
	for i, cert := range chain.Certs {
		out = append(out, regCertEntry{
			Position:        i,
			Subject:         cert.Subject.String(),
			Issuer:          cert.Issuer.String(),
			SerialNumber:    cert.SerialNumber.String(),
			NotAfter:        cert.NotAfter.UTC().Format("2006-01-02T15:04:05Z"),
			SHA1Fingerprint: sha1Hex(cert, true),
		})
	}
	return out
}

func documentsFor(cfg *Config, discovery, jwks []byte, discoveryName, jwksName string) []regDocument {
	mk := func(kind, name string, body []byte, url string) regDocument {
		d := regDocument{
			Kind:        kind,
			FileName:    name,
			PublishURL:  url,
			ContentType: "application/json",
		}
		if body == nil {
			d.Status = "pending: the signing key has not been created yet; the leader creates it in provisioning and this document then renders here and lands in the publish directory"
		} else {
			d.Status = "ready: copy the content exactly as it stands, change not one character, save it under the file name, and place it at the publish URL on the static hosting that serves the issuer address"
			d.Content = string(body)
		}
		return d
	}
	return []regDocument{
		mk("openid_configuration", discoveryName, discovery, cfg.IssuerURL+discoverySuffix),
		mk("jwks", jwksName, jwks, cfg.IssuerURL+jwksSuffix),
	}
}

func renderAliyunSet(cfg *Config, chain *TLSChain, ks KeyState, discovery, jwks []byte, generatedFrom string) (*registrationSet, error) {
	set := baseSet(cfg, ks, generatedFrom, "aliyun", AliyunRegistrationFile)
	set.Title = "Alibaba Cloud RAM registration information for this node's OIDC issuer"
	set.Scope = "This set registers the issuer with Alibaba Cloud RAM (OIDC identity provider, role, and the least-privilege policy for the KMS work) and walks the whole chain from publishing the issuer documents to the first key. The runtime chain runs on this cloud, on the business plugin's side: the plugin takes a freshly signed token from the node's JWT interface suite and spends it itself (AssumeRoleWithOIDC, STS temporary credentials, KMS) through the framework's generic HTTP callback. The node only signs; it exchanges nothing and calls no KMS API."
	set.Fingerprints = regFingerprints{
		Form:      "uppercase hexadecimal, no separators",
		Values:    chain.aliyunFingerprints(),
		Method:    "SHA-1 fingerprint of every non-leaf (CA) certificate in the chain the issuer address serves, leaf first; a chain of a single self-signed certificate contributes that certificate itself. RAM accepts at most 5. If the hosting's certificate chain changes (renewal under a new CA, a different chain), recompute and update the provider registration, or exchanges start failing.",
		Reproduce: "openssl s_client -connect <issuer-host>:443 -showcerts, split the chain into PEM files leaf first, then for each CA certificate: openssl x509 -in <cert>.pem -noout -fingerprint -sha1, and remove the colons",
		Chain:     chainEntries(chain),
	}
	trustPolicy := map[string]any{
		"Version": "1",
		"Statement": []any{
			map[string]any{
				"Effect": "Allow",
				"Action": "sts:AssumeRoleWithOIDC",
				"Principal": map[string]any{
					"Federated": []string{providerARNFor(cfg)},
				},
				"Condition": map[string]any{
					"StringEquals": map[string]any{
						"oidc:iss": cfg.IssuerURL,
						"oidc:aud": cfg.ClientID,
						"oidc:sub": cfg.Subject,
					},
				},
			},
		},
	}
	set.Registration = map[string]any{
		"console_path": "RAM console, SSO management, OIDC identity providers, create",
		"api":          "IMS CreateOIDCProvider",
		"fields": map[string]any{
			"OIDCProviderName":    "ratls-node",
			"IssuerUrl":           cfg.IssuerURL,
			"ClientIds":           []string{cfg.ClientID},
			"Fingerprints":        chain.aliyunFingerprints(),
			"IssuanceLimitTime":   1,
			"issuance_limit_note": "hours; the provider rejects tokens issued longer ago than this. The node's tokens live 5 minutes, so 1 hour is ample; the form's default is 12.",
			"Description":         "ratls-node OIDC issuer (SGX node cluster)",
		},
	}
	set.Role = map[string]any{
		"console_path": "RAM console, roles, create (or RAM CreateRole)",
		"api":          "RAM CreateRole",
		"fields": map[string]any{
			"RoleName":                 "ratls-node-kms",
			"Description":              "Assumed by the node's business plugin through OIDC federation with tokens the node signs; the plugin provisions and uses KMS keys under it.",
			"AssumeRolePolicyDocument": trustPolicy,
		},
		"permission_policy": map[string]any{
			"api": "RAM CreatePolicy, then AttachPolicyToRole with PolicyType Custom",
			"fields": map[string]any{
				"PolicyName":  "ratls-node-kms-provision",
				"Description": "Exactly the KMS actions the business plugin performs with the credentials this role hands it: the two creations (production key, ClientKey) and the three key operations (encrypt, decrypt, generate data key). Nothing else.",
				"PolicyDocument": map[string]any{
					"Version": "1",
					"Statement": []any{
						map[string]any{
							"Effect":   "Allow",
							"Action":   []string{"kms:CreateClientKey", "kms:CreateKey", "kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey"},
							"Resource": "*",
						},
					},
				},
			},
		},
	}
	set.Documents = documentsFor(cfg, discovery, jwks, AliyunDiscoveryFile, AliyunJWKSFile)
	set.Feedback = []regFeedback{
		{
			Value:       "OIDC provider ARN (acs:ram::<account-id>:oidc-provider/ratls-node)",
			ProducedBy:  "the CreateOIDCProvider response (the Arn field), or the provider's detail page in the RAM console",
			WhereItGoes: "node configuration RATLS_OIDC_PROVIDER_ARN, so the node surfaces it to the business plugin through the JWT suite's status answer and this information, and the trust policy above names the real principal; the plugin passes it to AssumeRoleWithOIDC itself",
			Status:      configuredOrNot(cfg.ProviderARN),
		},
		{
			Value:       "RAM role ARN (acs:ram::<account-id>:role/ratls-node-kms)",
			ProducedBy:  "the CreateRole response (the Role.Arn field), or the role's detail page in the RAM console",
			WhereItGoes: "node configuration RATLS_OIDC_ROLE_ARN, surfaced to the business plugin exactly as the provider ARN is; the plugin passes it to AssumeRoleWithOIDC itself",
			Status:      configuredOrNot(cfg.RoleARN),
		},
		{
			Value:       "production key ID, only when the key is created by hand instead of by the plugin",
			ProducedBy:  "the KMS CreateKey response (the KeyMetadata.KeyId field), or the key's detail page in the KMS console",
			WhereItGoes: "the business plugin's own configuration, so the plugin adopts that key instead of creating one",
			Status:      "handled on the plugin's side",
		},
		{
			Value:       "ClientKey material (ClientKeyId and PrivateKeyData)",
			ProducedBy:  "the business plugin's own CreateClientKey call; the response carries PrivateKeyData exactly once and KMS does not keep it",
			WhereItGoes: "the plugin's own keeping, on its side of the framework boundary; the node never sees it and it never appears in this information",
			Status:      "handled on the plugin's side",
		},
		{
			Value:       "STS temporary credentials",
			ProducedBy:  "the business plugin's AssumeRoleWithOIDC exchanges",
			WhereItGoes: "the plugin's memory only, refreshed before expiry; the node never holds them",
			Status:      "handled on the plugin's side",
		},
	}
	set.Runbook = []regStep{
		{1, "Publish the issuer documents", fmt.Sprintf("From this set's documents list, save each document's content under its file name without changing a character and place it on the static hosting that serves the issuer address %s: the discovery document at %s and the JWKS at %s, content type application/json. Until both are live at those URLs no registration can work: both clouds fetch them from there at verification time. The node itself takes no public inbound; these two public documents are the whole public surface.", cfg.IssuerURL, cfg.IssuerURL+discoverySuffix, cfg.IssuerURL+jwksSuffix)},
		{2, "Create the OIDC identity provider", "Use this set's registration fields exactly as given (console path or IMS CreateOIDCProvider). Note the provider ARN the response hands back."},
		{3, "Create the role and attach the policy", "Create the role with this set's trust policy (it names the provider ARN from step 2 and pins iss, aud and sub to this issuer's values), then create the permission policy from this set and attach it to the role. Note the role ARN the response hands back."},
		{4, "Create the KMS application access point", "In the KMS console create the application access point for the KMS instance the deployment uses, with a network access rule that admits the deployment's nodes: the business plugin reaches the KMS instance endpoint from its own network when it uses keys. The access point's name and the instance go into the business plugin's own configuration. This is the one part of the whole flow whose values come from the deployment layout rather than from this information."},
		{5, "Optional: create the production key by hand", "Skip this step to let the business plugin create the key itself in step 7. To have the plugin adopt an existing key instead, create it (KMS CreateKey), note its KeyId, and put it in the plugin's own configuration."},
		{6, "Write the handed-back values into the node configuration", "Set RATLS_OIDC_PROVIDER_ARN (step 2) and RATLS_OIDC_ROLE_ARN (step 3), then restart the node. Nothing else changes. On the restart this information prints again, with the values shown as configured, and the node surfaces both ARNs to the business plugin through the JWT suite's status answer."},
		{7, "The business plugin does the rest itself", "The plugin reads the provider and role ARNs from the node's JWT suite status, asks the suite for a freshly signed token, and spends it through the framework's generic HTTP callback: AssumeRoleWithOIDC for STS credentials, then CreateKey (unless step 5 adopted one) and CreateClientKey, keeping the once-returned PrivateKeyData on its own side. The node's part ended at signing: it holds no cloud credential and makes no cloud call."},
		{8, "Key rotation, when it comes", "Rotation is publish-first: the leader adds the new key to the state, the enlarged JWKS lands in the publish directory and is announced in the log; re-place the JWKS document (step 1) at the same URL; the node verifies the new key is live there and only then signs with it; the old key stays in the JWKS until its tokens have expired, then leaves it, and the JWKS is re-placed once more. The issuer address, the provider registration and the fingerprints do not change in a rotation."},
	}
	return &set, nil
}

func renderAWSSet(cfg *Config, chain *TLSChain, ks KeyState, discovery, jwks []byte, generatedFrom string) (*registrationSet, error) {
	set := baseSet(cfg, ks, generatedFrom, "aws", AWSRegistrationFile)
	set.Title = "AWS IAM registration information for this node's OIDC issuer"
	set.Scope = "This set registers the same issuer with AWS IAM (OpenID Connect provider and role) so the issuer also federates into AWS. The business plugin's key work runs on Alibaba Cloud KMS (see the aliyun set); nothing in this set is needed for it, and this set needs nothing from that one."
	providerHostPath := issuerHostPath(cfg.IssuerURL)
	trustPolicy := map[string]any{
		"Version": "2012-10-17",
		"Statement": []any{
			map[string]any{
				"Effect": "Allow",
				"Action": "sts:AssumeRoleWithWebIdentity",
				"Principal": map[string]any{
					"Federated": "arn:aws:iam::<account-id>:oidc-provider/" + providerHostPath,
				},
				"Condition": map[string]any{
					"StringEquals": map[string]any{
						providerHostPath + ":aud": cfg.ClientID,
						providerHostPath + ":sub": cfg.Subject,
					},
				},
			},
		},
	}
	set.Fingerprints = regFingerprints{
		Form:      "lowercase hexadecimal, exactly 40 characters",
		Values:    chain.awsThumbprints(),
		Method:    "SHA-1 thumbprint of the topmost certificate in the chain the issuer address serves (the last certificate in the served chain). AWS verifies the discovery and JWKS endpoints' TLS against its own trusted root library first and uses the registered thumbprints when the certificate is not from a trusted CA, so a self-signed chain is carried by this thumbprint. If the discovery and JWKS are ever served under different hosts, both hosts' topmost thumbprints must be listed (at most 5); here they share one host, so one thumbprint covers both.",
		Reproduce: "openssl s_client -connect <issuer-host>:443 -showcerts, take the last certificate in the chain, then: openssl x509 -in <cert>.pem -noout -fingerprint -sha1, remove the colons and lowercase the result",
		Chain:     chainEntries(chain),
	}
	set.Registration = map[string]any{
		"console_path": "IAM console, identity providers, add provider, OpenID Connect",
		"api":          "IAM CreateOpenIDConnectProvider",
		"fields": map[string]any{
			"Url":            cfg.IssuerURL,
			"ClientIDList":   []string{cfg.ClientID},
			"ThumbprintList": chain.awsThumbprints(),
		},
	}
	set.Role = map[string]any{
		"console_path": "IAM console, roles, create, web identity (or IAM CreateRole)",
		"api":          "IAM CreateRole",
		"fields": map[string]any{
			"RoleName":                 "ratls-node",
			"Description":              "Assumed by the ratls-node cluster through web identity federation with its own issuer.",
			"AssumeRolePolicyDocument": trustPolicy,
		},
		"notes": "Replace <account-id> in the trust policy with the AWS account ID and confirm the provider host-and-path matches the provider created in the registration step; the provider ARN the registration hands back (arn:aws:iam::<account-id>:oidc-provider/<host-and-path>) is exactly the principal the trust policy names. Attach whatever permissions the AWS-side use needs; this issuer's design assigns the AWS role no permissions of its own.",
	}
	set.Documents = documentsFor(cfg, discovery, jwks, AWSDiscoveryFile, AWSJWKSFile)
	set.Feedback = []regFeedback{
		{
			Value:       "OIDC provider ARN (arn:aws:iam::<account-id>:oidc-provider/<host-and-path>)",
			ProducedBy:  "the CreateOpenIDConnectProvider response (the OpenIDConnectProviderArn field), or the provider's page in the IAM console",
			WhereItGoes: "the trust policy's Federated principal above; it is an AWS-side value only and is not written into node configuration",
			Status:      "handled on the AWS side",
		},
		{
			Value:       "role ARN",
			ProducedBy:  "the CreateRole response, or the role's page in the IAM console",
			WhereItGoes: "whoever exchanges tokens against AWS uses it as the RoleArn of AssumeRoleWithWebIdentity; it is not written into node configuration",
			Status:      "handled on the AWS side",
		},
	}
	set.Runbook = []regStep{
		{1, "Publish the issuer documents", fmt.Sprintf("From this set's documents list, save each document's content under its file name without changing a character and place it on the static hosting that serves the issuer address %s: the discovery document at %s and the JWKS at %s, content type application/json. (These are the same documents the aliyun set carries, under this set's file names; the content is one issuer's and is identical.) AWS fetches them from there at verification time; the node itself takes no public inbound.", cfg.IssuerURL, cfg.IssuerURL+discoverySuffix, cfg.IssuerURL+jwksSuffix)},
		{2, "Create the OpenID Connect provider", "Use this set's registration fields exactly as given (console path or IAM CreateOpenIDConnectProvider). Note the provider ARN the response hands back."},
		{3, "Create the role", "Create the role with this set's trust policy, with <account-id> replaced and the provider ARN from step 2 as its principal; the policy pins aud and sub to this issuer's values. Attach the permissions the AWS-side use needs."},
		{4, "Exchange, when an AWS-side consumer needs credentials", "The consumer (the business plugin) asks the node for a token through the JWT interface suite (each node signs locally with the cluster key; tokens live 5 minutes) and calls STS AssumeRoleWithWebIdentity itself, through the framework's generic HTTP callback, with the role ARN from step 3 and the token; AWS verifies the signature against the published JWKS and the claims against the trust policy."},
		{5, "Key rotation, when it comes", "As in the aliyun set: publish the enlarged JWKS first (step 1), the node activates the new key only after verifying it is live, and the old key leaves the JWKS after the overlap; the provider registration and the thumbprint do not change in a rotation."},
	}
	return &set, nil
}

func providerARNFor(cfg *Config) string {
	if cfg.ProviderARN != "" {
		return cfg.ProviderARN
	}
	return "acs:ram::<account-id>:oidc-provider/ratls-node"
}

func configuredOrNot(v string) string {
	if v == "" {
		return "not configured yet; the value appears here once it is written into the configuration"
	}
	return "configured: " + v
}

// issuerHostPath returns the issuer URL without its scheme:
// the host plus path form AWS uses inside provider ARNs and
// condition keys.
func issuerHostPath(issuerURL string) string {
	return strings.TrimPrefix(strings.TrimPrefix(issuerURL, "https://"), "http://")
}
