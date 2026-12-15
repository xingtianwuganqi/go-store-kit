package storekit

import (
	"context"
	"crypto/x509"
	_ "embed"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"

	jose "github.com/go-jose/go-jose/v4"
)

//go:embed certs/apple_root_ca_g3.pem
var appleRootG3PEM []byte

type TransactionPayload struct {
	TransactionID         string `json:"transactionId"`
	OriginalTransactionID string `json:"originalTransactionId"`
	BundleID              string `json:"bundleId"`
	ProductID             string `json:"productId"`
	Type                  string `json:"type"`
	PurchaseDate          int64  `json:"purchaseDate"`
	ExpiresDate           int64  `json:"expiresDate"`
	RevocationDate        int64  `json:"revocationDate"`
	Environment           string `json:"environment"`
	AppAccountToken       string `json:"appAccountToken"`
	Quantity              int    `json:"quantity"`
	SignedDate            int64  `json:"signedDate"`
	InAppOwnershipType    string `json:"inAppOwnershipType"`
}

type RenewalInfo struct {
	Environment            string `json:"environment"`
	OriginalTransactionID  string `json:"originalTransactionId"`
	AutoRenewStatus        int    `json:"autoRenewStatus"`
	ExpirationIntent       int    `json:"expirationIntent"`
	GracePeriodExpiresDate int64  `json:"gracePeriodExpiresDate"`
	IsInBillingRetryPeriod bool   `json:"isInBillingRetryPeriod"`
	SignedDate             int64  `json:"signedDate"`
}

type NotificationData struct {
	Environment           string `json:"environment"`
	BundleID              string `json:"bundleId"`
	BundleVersion         string `json:"bundleVersion"`
	SignedTransactionInfo string `json:"signedTransactionInfo"`
	SignedRenewalInfo     string `json:"signedRenewalInfo"`
	Status                int    `json:"status"`
}

type NotificationPayload struct {
	NotificationType string           `json:"notificationType"`
	Subtype          string           `json:"subtype"`
	NotificationUUID string           `json:"notificationUUID"`
	Version          string           `json:"version"`
	SignedDate       int64            `json:"signedDate"`
	Data             NotificationData `json:"data"`
}

type Verifier interface {
	VerifyTransaction(ctx context.Context, signed string) (*TransactionPayload, error)
	VerifyNotification(ctx context.Context, signed string) (*NotificationPayload, error)
	VerifyRenewal(ctx context.Context, signed string) (*RenewalInfo, error)
}

// VerifierConfig configures trusted roots and optional application checks.
// Set BundleID and Environment when verifying purchases for a specific app.
type VerifierConfig struct {
	BundleID    string
	Environment string
	// RootCAPEM adds trust anchors alongside the embedded Apple Root CA - G3.
	RootCAPEM string
}

type JWSVerifier struct {
	roots *x509.CertPool
	cfg   VerifierConfig
}

// NewJWSVerifier builds a verifier for StoreKit 2 and App Store signed data.
func NewJWSVerifier(cfg VerifierConfig) (*JWSVerifier, error) {
	environment, err := canonicalEnvironment(cfg.Environment)
	if err != nil {
		return nil, err
	}
	cfg.Environment = environment
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(appleRootG3PEM) {
		return nil, errors.New("failed to load embedded apple root")
	}
	if cfg.RootCAPEM != "" {
		if !pool.AppendCertsFromPEM([]byte(cfg.RootCAPEM)) {
			return nil, errors.New("failed to load configured apple root")
		}
	}
	return &JWSVerifier{roots: pool, cfg: cfg}, nil
}

func (v *JWSVerifier) VerifyTransaction(_ context.Context, signed string) (*TransactionPayload, error) {
	raw, err := v.verify(signed)
	if err != nil {
		return nil, err
	}
	var payload TransactionPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, errors.New("invalid transaction payload")
	}
	if payload.TransactionID == "" {
		return nil, errors.New("transaction id missing")
	}
	if err := v.verifyApp(payload.BundleID, payload.Environment); err != nil {
		return nil, err
	}
	return &payload, nil
}

func (v *JWSVerifier) VerifyNotification(_ context.Context, signed string) (*NotificationPayload, error) {
	raw, err := v.verify(signed)
	if err != nil {
		return nil, err
	}
	var payload NotificationPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, errors.New("invalid notification payload")
	}
	if payload.NotificationUUID == "" || payload.NotificationType == "" {
		return nil, errors.New("notification payload missing identifiers")
	}
	if err := v.verifyApp(payload.Data.BundleID, payload.Data.Environment); err != nil {
		return nil, err
	}
	return &payload, nil
}

func (v *JWSVerifier) VerifyRenewal(_ context.Context, signed string) (*RenewalInfo, error) {
	raw, err := v.verify(signed)
	if err != nil {
		return nil, err
	}
	var payload RenewalInfo
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, errors.New("invalid renewal payload")
	}
	if err := v.verifyEnvironment(payload.Environment); err != nil {
		return nil, err
	}
	return &payload, nil
}

func (v *JWSVerifier) verifyApp(bundleID, environment string) error {
	if v.cfg.BundleID != "" && bundleID != v.cfg.BundleID {
		return errors.New("apple bundle mismatch")
	}
	return v.verifyEnvironment(environment)
}

func (v *JWSVerifier) verifyEnvironment(environment string) error {
	if v.cfg.Environment != "" {
		actual, err := canonicalEnvironment(environment)
		if err != nil || actual != v.cfg.Environment {
			return errors.New("apple environment mismatch")
		}
	}
	return nil
}

func (v *JWSVerifier) verify(token string) ([]byte, error) {
	jws, err := jose.ParseSignedCompact(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil || len(jws.Signatures) != 1 {
		return nil, errors.New("invalid apple JWS")
	}
	chains, err := jws.Signatures[0].Protected.Certificates(x509.VerifyOptions{
		Roots:     v.roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, fmt.Errorf("apple certificate chain verification failed: %w", err)
	}
	// App Store signing certificates require the leaf and WWDR extensions
	// checked by Apple's App Store Server Library.
	leafOID := asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 11, 1}
	intermediateOID := asn1.ObjectIdentifier{1, 2, 840, 113635, 100, 6, 2, 1}
	for _, chain := range chains {
		if len(chain) != 3 || !hasCertificateExtension(chain[0], leafOID) || !hasCertificateExtension(chain[1], intermediateOID) {
			continue
		}
		payload, err := jws.Verify(chain[0].PublicKey)
		if err != nil {
			return nil, errors.New("apple JWS signature verification failed")
		}
		return payload, nil
	}
	return nil, errors.New("certificate chain is not authorized for App Store signing")
}

func hasCertificateExtension(cert *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, extension := range cert.Extensions {
		if extension.Id.Equal(oid) {
			return true
		}
	}
	return false
}
