package oidckms

import (
	"encoding/json"
	"fmt"
	"net/url"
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
// public issuer values, public key material, the fingerprint
// provenance both clouds' registrations need, and policy documents.
// Private keys, ClientKey material, and STS credentials never
// appear in it.

// KeyState is the live signing-key state the registration
// information reports. Algorithm is the TLS-standard name of
// the algorithm the standing key was created under; it is
// empty while no key exists, when the creation rule itself
// (see baseSet) is what the information reports.
type KeyState struct {
	Exists    bool
	KID       string
	Algorithm string
	// HasCSR reports whether the standing state's
	// documents carry the key's certificate signing
	// request. It is empty (false) for every state created
	// before the CSR existed; the key manager's completion
	// act (see Issuer.CompleteCSR) fills it in.
	HasCSR bool
	// CertVersion is the certificate version the standing
	// key was created under: the value of the contract's
	// certificate-version marker at the key's creation,
	// bound into the state in the creation act (the
	// rotation ruling, 2027-01-02: the leader saves the
	// version marker synchronously at every creation, and
	// the version comes out together with the creation's
	// outputs). It is empty for a key created when no
	// version was named.
	CertVersion string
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
	Status      string `json:"status"`
	KID         string `json:"kid,omitempty"`
	Algorithm   string `json:"algorithm"`
	CertVersion string `json:"cert_version,omitempty"`
}

type regFingerprints struct {
	Form      string `json:"form"`
	Source    string `json:"source"`
	Method    string `json:"method"`
	Reproduce string `json:"reproduce_with"`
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
func RenderRegistration(cfg *Config, ks KeyState, discovery, jwks, csr []byte, generatedFrom string) ([]byte, error) {
	_, _, full, err := renderRegistrationSets(cfg, ks, discovery, jwks, csr, generatedFrom)
	return full, err
}

// renderRegistrationSets renders both sets and the combined
// document from one pass over the inputs.
func renderRegistrationSets(cfg *Config, ks KeyState, discovery, jwks, csr []byte, generatedFrom string) (aliyunSet, awsSet, full []byte, err error) {
	a, err := renderAliyunSet(cfg, ks, discovery, jwks, csr, generatedFrom)
	if err != nil {
		return nil, nil, nil, err
	}
	w, err := renderAWSSet(cfg, ks, discovery, jwks, csr, generatedFrom)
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
	// The signing algorithm the sets report is the standing
	// key's, by its TLS-standard name (the JOSE name lives in
	// the discovery document and the tokens). Before a key
	// exists there is no standing algorithm to report: the
	// issuer's algorithm field then names the creation
	// default, and the signing key's status states the rule
	// the creation will follow.
	alg := ks.Algorithm
	if alg == "" {
		alg = DefaultSigningAlgorithm
	}
	set := registrationSet{
		Cloud:           cloud,
		ContainsSecrets: false,
		GeneratedFrom:   generatedFrom,
		Issuer: regIssuer{
			IssuerURL:            cfg.IssuerURL,
			ClientID:             ClientID,
			Subject:              Subject,
			SigningAlgorithm:     alg,
			TokenLifetimeSeconds: int(tokenLifetime.Seconds()),
			DiscoveryURL:         cfg.IssuerURL + discoverySuffix,
			JWKSURL:              cfg.IssuerURL + jwksSuffix,
		},
		SigningKey: regSigningKey{Algorithm: alg},
	}
	set.Surfaces = fmt.Sprintf("This %s set is one render with three surfaces, all byte-identical: the node's registration endpoint (path %s on its own listener) returns it as the %q section of one JSON document; the node prints it at every startup as its own block; and the file %s in the publish directory (a fixed directory in the node's data area) holds the same bytes.", cloud, registrationSuffix, cloud, file)
	if ks.Exists {
		set.SigningKey.Status = "created; the cluster's nodes all sign with this one key and serve the same JWKS"
		set.SigningKey.KID = ks.KID
		set.SigningKey.CertVersion = ks.CertVersion
	} else {
		set.SigningKey.Status = "not created yet; the leader creates it as cluster state, under the signing algorithm the contract's ratls.config.oidcSigningAlg entry names at creation time, or " + DefaultSigningAlgorithm + " when the contract carries no such entry, and it then appears here, in the JWKS, and in the publish directory without any operator action"
	}
	return set
}

func documentsFor(cfg *Config, discovery, jwks, csr []byte, discoveryName, jwksName, csrName string) []regDocument {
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
	docs := []regDocument{
		mk("openid_configuration", discoveryName, discovery, cfg.IssuerURL+discoverySuffix),
		mk("jwks", jwksName, jwks, cfg.IssuerURL+jwksSuffix),
	}
	// The certificate signing request rides the same
	// documents list, under its own kind and media type.
	// Its destination differs from the two publishable
	// documents: it is not placed on the static hosting
	// but taken to a certificate authority, so its publish
	// URL names the node's own document endpoint the
	// operator copies it from, and its status says where
	// the issued certificate goes.
	csrDoc := regDocument{
		Kind:        "certificate_signing_request",
		FileName:    csrName,
		PublishURL:  cfg.IssuerURL + documentsPrefix + csrName,
		ContentType: CSRContentType,
	}
	if csr == nil {
		csrDoc.Status = "pending: the signing key has not been created yet; the leader creates it in provisioning and the signing request then renders here and lands in the publish directory"
	} else {
		csrDoc.Status = "ready: take the content exactly as it stands, change not one character, and give it to the certificate authority that is to certify the cluster's signing key; the certificate the CA issues is recorded on the contract as the ratls.config.oidcIssuerCert configuration entry, and until such a certificate stands there the nodes' identity certificates are self-signed under this same key"
		csrDoc.Content = string(csr)
	}
	return append(docs, csrDoc)
}

func renderAliyunSet(cfg *Config, ks KeyState, discovery, jwks, csr []byte, generatedFrom string) (*registrationSet, error) {
	set := baseSet(cfg, ks, generatedFrom, "aliyun", AliyunRegistrationFile)
	set.Title = "Alibaba Cloud RAM registration information for this node's OIDC issuer"
	set.Scope = "This set registers the issuer with Alibaba Cloud RAM (OIDC identity provider, role, and the least-privilege policy for the KMS work) and walks the whole chain from publishing the issuer documents to the first key. The runtime chain runs on this cloud, on the business plugin's side: the plugin takes a freshly signed token from the node's JWT interface suite and spends it itself (AssumeRoleWithOIDC, STS temporary credentials, KMS) through the framework's generic HTTP callback. The node only signs; it exchanges nothing and calls no KMS API."
	set.Fingerprints = regFingerprints{
		Form:      "uppercase hexadecimal, no separators",
		Source:    "the TLS certificate chain the hosted issuer endpoint serves at registration time. The node holds no copy of that chain and computes nothing from one: the issuer documents live on static hosting, the node serves no TLS for the issuer, and the chain is the hosting's, liable to change (renewal, a different CA) without the node knowing. The values are taken from the live endpoint when registering: the RAM console's fingerprint fetch reads them off the endpoint itself, and an API registration computes them from the endpoint with the commands under reproduce_with.",
		Method:    "SHA-1 fingerprint of every non-leaf (CA) certificate in the chain the issuer address serves, leaf first; a chain of a single self-signed certificate contributes that certificate itself. RAM accepts at most 5. If the hosting's certificate chain changes, update the provider's fingerprints, or exchanges start failing.",
		Reproduce: fmt.Sprintf("openssl s_client -connect %s:443 -servername %s -showcerts, split the served chain into PEM files leaf first, then for each CA certificate: openssl x509 -in <cert>.pem -noout -fingerprint -sha1, and remove the colons", issuerHost(cfg.IssuerURL), issuerHost(cfg.IssuerURL)),
	}
	// The trust policy's action is sts:AssumeRole, not the
	// API's name: in RAM's policy language every role
	// assumption, OIDC federation included, is the one action
	// sts:AssumeRole, and a policy naming
	// sts:AssumeRoleWithOIDC matches nothing. Measured in the
	// Segment 27 real-cloud run on 2026-12-17: STS answered
	// the exchange with AuthenticationFail.NoPermission
	// (ImplicitDeny on the AssumeRolePolicy, diagnostic
	// AuthAction sts:AssumeRole) until the role's policy
	// carried sts:AssumeRole; with it, the same token
	// exchanged successfully.
	trustPolicy := map[string]any{
		"Version": "1",
		"Statement": []any{
			map[string]any{
				"Effect": "Allow",
				"Action": "sts:AssumeRole",
				"Principal": map[string]any{
					"Federated": []string{"acs:ram::<account-id>:oidc-provider/ratls-node"},
				},
				"Condition": map[string]any{
					"StringEquals": map[string]any{
						"oidc:iss": cfg.IssuerURL,
						"oidc:aud": ClientID,
						"oidc:sub": Subject,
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
			"ClientIds":           []string{ClientID},
			"Fingerprints":        "taken at registration time from the chain the issuer endpoint serves; see this set's fingerprints section for the source and the method",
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
	set.Documents = documentsFor(cfg, discovery, jwks, csr, AliyunDiscoveryFile, AliyunJWKSFile, AliyunCSRFile)
	set.Feedback = []regFeedback{
		{
			Value:       "OIDC provider ARN (acs:ram::<account-id>:oidc-provider/ratls-node)",
			ProducedBy:  "the CreateOIDCProvider response (the Arn field), or the provider's detail page in the RAM console",
			WhereItGoes: "the business plugin's own configuration: the plugin passes it to AssumeRoleWithOIDC itself, and the trust policy above names it as the principal once the placeholder account ID is replaced with the real one. It never goes into the node's configuration: the host only signs and never uses it",
			Status:      "handled on the plugin's side",
		},
		{
			Value:       "RAM role ARN (acs:ram::<account-id>:role/ratls-node-kms)",
			ProducedBy:  "the CreateRole response (the Role.Arn field), or the role's detail page in the RAM console",
			WhereItGoes: "the business plugin's own configuration, exactly as the provider ARN: the plugin passes it to AssumeRoleWithOIDC itself. It never goes into the node's configuration: the host only signs and never uses it",
			Status:      "handled on the plugin's side",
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
		{6, "Write the handed-back values into the business plugin's configuration", "Put the provider ARN (step 2) and the role ARN (step 3) into the business plugin's own configuration; the plugin passes both to AssumeRoleWithOIDC itself. Nothing is written into the node's configuration and no restart is involved: the host only signs and never uses these values."},
		{7, "The business plugin does the rest itself", "The plugin reads the provider and role ARNs from its own configuration, asks the suite for a freshly signed token, and spends it through the framework's generic HTTP callback: AssumeRoleWithOIDC for STS credentials, then CreateKey (unless step 5 adopted one) and CreateClientKey, keeping the once-returned PrivateKeyData on its own side. The node's part ended at signing: it holds no cloud credential and makes no cloud call."},
	}
	return &set, nil
}

func renderAWSSet(cfg *Config, ks KeyState, discovery, jwks, csr []byte, generatedFrom string) (*registrationSet, error) {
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
						providerHostPath + ":aud": ClientID,
						providerHostPath + ":sub": Subject,
					},
				},
			},
		},
	}
	set.Fingerprints = regFingerprints{
		Form:      "lowercase hexadecimal, exactly 40 characters",
		Source:    "the TLS certificate chain the hosted issuer endpoint serves at registration time. The node holds no copy of that chain and computes nothing from one: the issuer documents live on static hosting, the node serves no TLS for the issuer, and the chain is the hosting's, liable to change without the node knowing. The values are taken from the live endpoint when registering, with the commands under reproduce_with.",
		Method:    "SHA-1 thumbprint of the topmost certificate in the chain the issuer address serves (the last certificate in the served chain). AWS verifies the discovery and JWKS endpoints' TLS against its own trusted root library first and uses the registered thumbprints when the certificate is not from a trusted CA, so a self-signed chain is carried by this thumbprint. If the discovery and JWKS are ever served under different hosts, both hosts' topmost thumbprints must be listed (at most 5); here they share one host, so one thumbprint covers both.",
		Reproduce: fmt.Sprintf("openssl s_client -connect %s:443 -servername %s -showcerts, take the last certificate in the served chain, then: openssl x509 -in <cert>.pem -noout -fingerprint -sha1, remove the colons and lowercase the result", issuerHost(cfg.IssuerURL), issuerHost(cfg.IssuerURL)),
	}
	set.Registration = map[string]any{
		"console_path": "IAM console, identity providers, add provider, OpenID Connect",
		"api":          "IAM CreateOpenIDConnectProvider",
		"fields": map[string]any{
			"Url":            cfg.IssuerURL,
			"ClientIDList":   []string{ClientID},
			"ThumbprintList": "taken at registration time from the chain the issuer endpoint serves; see this set's fingerprints section for the source and the method",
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
	set.Documents = documentsFor(cfg, discovery, jwks, csr, AWSDiscoveryFile, AWSJWKSFile, AWSCSRFile)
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
	}
	return &set, nil
}

// issuerHostPath returns the issuer URL without its scheme:
// the host plus path form AWS uses inside provider ARNs and
// condition keys.
func issuerHostPath(issuerURL string) string {
	return strings.TrimPrefix(strings.TrimPrefix(issuerURL, "https://"), "http://")
}

// issuerHost returns the issuer URL's host alone, the address
// the registration's fingerprint commands connect to.
func issuerHost(issuerURL string) string {
	u, err := url.Parse(issuerURL)
	if err != nil || u.Host == "" {
		return issuerHostPath(issuerURL)
	}
	return u.Host
}
