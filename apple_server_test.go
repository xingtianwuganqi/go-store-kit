package storekit

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

func TestAppStoreServerClient(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "api.p8")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}

	client := NewAppStoreServerClient(
		ServerConfig{IssuerID: "issuer", KeyID: "key", PrivateKeyPath: path},
		"com.example.app", EnvironmentProduction, transactionVerifierFunc(func(_ context.Context, signed string) (*TransactionPayload, error) {
			if signed != "signed-transaction" {
				t.Fatalf("unexpected transaction JWS %q", signed)
			}
			return &TransactionPayload{TransactionID: "123"}, nil
		}),
	)
	client.httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		claims := jwt.MapClaims{}
		token, err := jwt.ParseWithClaims(strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer "), claims,
			func(_ *jwt.Token) (any, error) { return &key.PublicKey, nil },
			jwt.WithValidMethods([]string{"ES256"}), jwt.WithIssuer("issuer"),
			jwt.WithAudience("appstoreconnect-v1"), jwt.WithExpirationRequired(),
		)
		if err != nil || token.Header["kid"] != "key" || claims["bid"] != "com.example.app" {
			t.Fatalf("invalid App Store authorization token: %v", err)
		}
		var body string
		switch req.URL.String() {
		case "https://api.storekit.apple.com/inApps/v1/transactions/123":
			body = `{"signedTransactionInfo":"signed-transaction"}`
		case "https://api.storekit-sandbox.apple.com/inApps/v1/subscriptions/123":
			body = `{"data":[{"lastTransactions":[{"status":1,"signedTransactionInfo":"txn","signedRenewalInfo":"renewal"}]}]}`
		default:
			t.Fatalf("unexpected request URL %s", req.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})

	ctx := context.Background()
	txn, err := client.GetTransactionInfo(ctx, "123", "")
	if err != nil || txn.TransactionID != "123" {
		t.Fatalf("GetTransactionInfo = %v, %v", txn, err)
	}
	statuses, err := client.GetSubscriptionStatuses(ctx, "123", "Sandbox")
	want := SubscriptionStatus{Status: 1, SignedTransactionInfo: "txn", SignedRenewalInfo: "renewal"}
	if err != nil || len(statuses) != 1 || statuses[0] != want {
		t.Fatalf("GetSubscriptionStatuses = %v, %v", statuses, err)
	}
	if _, err := client.GetTransactionInfo(ctx, "123", "typo"); err == nil {
		t.Fatal("expected rejection for an unknown environment")
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

type transactionVerifierFunc func(context.Context, string) (*TransactionPayload, error)

func (f transactionVerifierFunc) VerifyTransaction(ctx context.Context, signed string) (*TransactionPayload, error) {
	return f(ctx, signed)
}
