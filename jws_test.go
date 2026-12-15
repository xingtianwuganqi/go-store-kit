package storekit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
)

func TestVerifySignedData(t *testing.T) {
	signer, rootPEM := testSigner(t)
	verifier, err := NewJWSVerifier(VerifierConfig{
		BundleID: "com.example.app", Environment: EnvironmentSandbox, RootCAPEM: rootPEM,
	})
	if err != nil {
		t.Fatal(err)
	}

	sign := func(payload any) string {
		t.Helper()
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		jws, err := signer.Sign(raw)
		if err != nil {
			t.Fatal(err)
		}
		compact, err := jws.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}
		return compact
	}

	ctx := context.Background()
	transaction := TransactionPayload{
		TransactionID: "123", OriginalTransactionID: "123",
		BundleID: "com.example.app", Environment: "Sandbox",
	}
	signed := sign(transaction)
	got, err := verifier.VerifyTransaction(ctx, signed)
	if err != nil || *got != transaction {
		t.Fatalf("VerifyTransaction = %v, %v", got, err)
	}

	notification := NotificationPayload{
		NotificationType: "DID_RENEW", NotificationUUID: "event-id",
		Data: NotificationData{
			BundleID: transaction.BundleID, Environment: transaction.Environment,
			SignedTransactionInfo: signed,
		},
	}
	event, err := verifier.VerifyNotification(ctx, sign(notification))
	if err != nil || *event != notification {
		t.Fatalf("VerifyNotification = %v, %v", event, err)
	}

	renewal := RenewalInfo{OriginalTransactionID: "123", Environment: "Sandbox", AutoRenewStatus: 1}
	info, err := verifier.VerifyRenewal(ctx, sign(renewal))
	if err != nil || *info != renewal {
		t.Fatalf("VerifyRenewal = %v, %v", info, err)
	}

	wrongApp := transaction
	wrongApp.BundleID = "com.example.other"
	wrongEnvironment := transaction
	wrongEnvironment.Environment = "Production"
	tampered := strings.Split(signed, ".")
	tampered[1] = strings.Split(sign(wrongApp), ".")[1]
	for name, token := range map[string]string{
		"wrong bundle": sign(wrongApp), "wrong environment": sign(wrongEnvironment),
		"tampered payload": strings.Join(tampered, "."),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := verifier.VerifyTransaction(ctx, token); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
	untrustedVerifier, err := NewJWSVerifier(VerifierConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := untrustedVerifier.VerifyTransaction(ctx, signed); err == nil {
		t.Fatal("expected rejection for an untrusted certificate chain")
	}
}

func testSigner(t *testing.T) (jose.Signer, string) {
	t.Helper()
	var parent *x509.Certificate
	var parentKey *ecdsa.PrivateKey
	var chain []string
	var rootPEM string
	for i, oid := range []asn1.ObjectIdentifier{
		nil, {1, 2, 840, 113635, 100, 6, 2, 1}, {1, 2, 840, 113635, 100, 6, 11, 1},
	} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)),
			NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			BasicConstraintsValid: true, IsCA: i < 2, KeyUsage: x509.KeyUsageDigitalSignature,
		}
		if template.IsCA {
			template.KeyUsage |= x509.KeyUsageCertSign
		}
		if oid != nil {
			template.ExtraExtensions = []pkix.Extension{{Id: oid, Value: []byte{5, 0}}}
		}
		if i == 0 {
			parent, parentKey = template, key
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		parent, err = x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		parentKey = key
		chain = append([]string{base64.StdEncoding.EncodeToString(der)}, chain...)
		if i == 0 {
			rootPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		}
	}
	options := (&jose.SignerOptions{}).WithHeader("x5c", chain)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: parentKey}, options)
	if err != nil {
		t.Fatal(err)
	}
	return signer, rootPEM
}
