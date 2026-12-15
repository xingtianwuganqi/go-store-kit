package storekit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var ErrAppleServerNotConfigured = errors.New("app store server api is not configured")

type SubscriptionStatus struct {
	Status                int
	SignedTransactionInfo string
	SignedRenewalInfo     string
}

// TransactionVerifier verifies and decodes a signed transaction.
type TransactionVerifier interface {
	VerifyTransaction(ctx context.Context, signed string) (*TransactionPayload, error)
}

type ServerAPI interface {
	GetTransactionInfo(ctx context.Context, transactionID, environment string) (*TransactionPayload, error)
	GetSubscriptionStatuses(ctx context.Context, originalTransactionID, environment string) ([]SubscriptionStatus, error)
}

// ServerConfig contains the App Store Connect In-App Purchase API credentials.
// PrivateKeyPath points to the .p8 file and is read when signing API requests.
type ServerConfig struct {
	IssuerID       string
	KeyID          string
	PrivateKeyPath string
}

type AppStoreServerClient struct {
	cfg         ServerConfig
	bundleID    string
	verifier    TransactionVerifier
	httpClient  *http.Client
	environment string
}

func NewAppStoreServerClient(cfg ServerConfig, bundleID, environment string, verifier TransactionVerifier) *AppStoreServerClient {
	return &AppStoreServerClient{
		cfg: cfg, bundleID: bundleID, verifier: verifier, environment: environment,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return errors.New("app store server redirect rejected")
			},
		},
	}
}

const (
	EnvironmentProduction = "production"
	EnvironmentSandbox    = "sandbox"
)

func canonicalEnvironment(environment string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(environment)) {
	case "":
		return "", nil
	case EnvironmentProduction, "prod":
		return EnvironmentProduction, nil
	case EnvironmentSandbox:
		return EnvironmentSandbox, nil
	default:
		return "", fmt.Errorf("unsupported app store environment %q", environment)
	}
}

func (c *AppStoreServerClient) baseURL(environment string) (string, error) {
	if environment == "" {
		environment = c.environment
	}
	environment, err := canonicalEnvironment(environment)
	if err != nil {
		return "", err
	}
	if environment == EnvironmentProduction {
		return "https://api.storekit.apple.com", nil
	}
	return "https://api.storekit-sandbox.apple.com", nil
}

func (c *AppStoreServerClient) GetTransactionInfo(ctx context.Context, transactionID, environment string) (*TransactionPayload, error) {
	if c.verifier == nil {
		return nil, errors.New("app store transaction verifier is required")
	}
	var resp struct {
		SignedTransactionInfo string `json:"signedTransactionInfo"`
	}
	if err := c.get(ctx, environment, "/inApps/v1/transactions/"+url.PathEscape(transactionID), &resp); err != nil {
		return nil, err
	}
	if resp.SignedTransactionInfo == "" {
		return nil, errors.New("app store returned no signed transaction")
	}
	return c.verifier.VerifyTransaction(ctx, resp.SignedTransactionInfo)
}

// GetSubscriptionStatuses returns the signed transaction and renewal strings
// from each subscription group. Verify these strings before using their data.
func (c *AppStoreServerClient) GetSubscriptionStatuses(ctx context.Context, originalTransactionID, environment string) ([]SubscriptionStatus, error) {
	var resp struct {
		Data []struct {
			LastTransactions []struct {
				Status                int    `json:"status"`
				SignedTransactionInfo string `json:"signedTransactionInfo"`
				SignedRenewalInfo     string `json:"signedRenewalInfo"`
			} `json:"lastTransactions"`
		} `json:"data"`
	}
	if err := c.get(ctx, environment, "/inApps/v1/subscriptions/"+url.PathEscape(originalTransactionID), &resp); err != nil {
		return nil, err
	}
	var out []SubscriptionStatus
	for _, d := range resp.Data {
		for _, t := range d.LastTransactions {
			out = append(out, SubscriptionStatus{
				Status: t.Status, SignedTransactionInfo: t.SignedTransactionInfo, SignedRenewalInfo: t.SignedRenewalInfo,
			})
		}
	}
	return out, nil
}

func (c *AppStoreServerClient) get(ctx context.Context, environment, path string, out any) error {
	baseURL, err := c.baseURL(environment)
	if err != nil {
		return err
	}
	token, err := c.bearerToken()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("app store server request: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("app store server status %d", resp.StatusCode)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode app store response: %w", err)
	}
	return nil
}

func (c *AppStoreServerClient) bearerToken() (string, error) {
	if c.cfg.IssuerID == "" || c.cfg.KeyID == "" || c.cfg.PrivateKeyPath == "" || c.bundleID == "" {
		return "", ErrAppleServerNotConfigured
	}
	pem, err := os.ReadFile(c.cfg.PrivateKeyPath)
	if err != nil {
		return "", fmt.Errorf("read App Store Server API key: %w", err)
	}
	key, err := jwt.ParseECPrivateKeyFromPEM(pem)
	if err != nil {
		return "", fmt.Errorf("parse apple api key: %w", err)
	}
	now := time.Now()
	claims := jwt.RegisteredClaims{
		Issuer:    c.cfg.IssuerID,
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(20 * time.Minute)),
		Audience:  jwt.ClaimStrings{"appstoreconnect-v1"},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, struct {
		jwt.RegisteredClaims
		BundleID string `json:"bid"`
	}{claims, c.bundleID})
	tok.Header["kid"] = c.cfg.KeyID
	tok.Header["typ"] = "JWT"
	return tok.SignedString(key)
}
