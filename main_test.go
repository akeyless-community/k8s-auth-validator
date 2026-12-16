package main

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	akeyless "github.com/akeylesslabs/akeyless-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRetrieveListOfGatewaysUsingToken(t *testing.T) {
	origExit := exitFunc
	defer func() { exitFunc = origExit }()

	mockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/list-gateways" {
			http.NotFound(w, r)
			return
		}
		var reqBody struct {
			Token string `json:"token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&reqBody)

		switch reqBody.Token {
		case "valid-token":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"clusters": [{"cluster_name": "test-gateway"}]}`))
		case "expired":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error": "token expired"}`))
		case "empty":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"clusters": []}`))
		case "error":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error": "internal server error"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockServer.Close()

	client := akeyless.NewAPIClient(&akeyless.Configuration{
		Servers: []akeyless.ServerConfiguration{
			{
				URL: mockServer.URL,
			},
		},
	}).V2Api

	t.Run("Successful call", func(t *testing.T) {
		exitCalled := false
		exitFunc = func(int) { exitCalled = true }
		gatewayListResponse := retrieveListOfGatewaysUsingToken(client, "valid-token")
		assert.False(t, exitCalled)
		assert.NotEmpty(t, gatewayListResponse.GetClusters())
	})

	t.Run("Expired token", func(t *testing.T) {
		exitCode := 0
		exitFunc = func(code int) { exitCode = code }
		retrieveListOfGatewaysUsingToken(client, "expired")
		assert.Equal(t, EXIT_CODE_ERROR, exitCode)
	})

	t.Run("Token not set", func(t *testing.T) {
		exitCode := 0
		exitFunc = func(code int) { exitCode = code }
		retrieveListOfGatewaysUsingToken(client, "")
		assert.Equal(t, EXIT_CODE_ERROR, exitCode)
	})

	t.Run("Empty list of gateways", func(t *testing.T) {
		exitCalled := false
		exitFunc = func(int) { exitCalled = true }
		gatewayListResponse := retrieveListOfGatewaysUsingToken(client, "empty")
		assert.False(t, exitCalled)
		assert.Empty(t, gatewayListResponse.GetClusters())
	})

	t.Run("Error response from API Gateway", func(t *testing.T) {
		exitCode := 0
		exitFunc = func(code int) { exitCode = code }
		retrieveListOfGatewaysUsingToken(client, "error")
		assert.Equal(t, EXIT_CODE_ERROR, exitCode)
	})
}

func TestRedactKubeAuthConfigs(t *testing.T) {
	const fakePrvKey = "-----BEGIN RSA PRIVATE KEY-----\nSUPER-SECRET-PRIVATE-KEY\n-----END RSA PRIVATE KEY-----"
	const fakeJWT = "eyJhbGciOiJSUzI1NiJ9.SUPER-SECRET-REVIEWER-JWT.sig"

	input := KubeAuthConfigs{
		K8SAuths: []KubeAuthConfig{
			{
				Name:                "prod-k8s",
				AuthMethodAccessID:  "p-12345",
				K8SHost:             "https://k8s.example.com",
				AuthMethodPrvKeyPem: fakePrvKey,
				K8STokenReviewerJwt: fakeJWT,
			},
		},
	}

	redacted := redactKubeAuthConfigs(input)
	raw, err := json.Marshal(redacted)
	require.NoError(t, err)

	assert.NotContains(t, string(raw), fakePrvKey)
	assert.NotContains(t, string(raw), fakeJWT)
	assert.Equal(t, redactedPlaceholder, redacted.K8SAuths[0].AuthMethodPrvKeyPem)
	assert.Equal(t, redactedPlaceholder, redacted.K8SAuths[0].K8STokenReviewerJwt)
	assert.Equal(t, "prod-k8s", redacted.K8SAuths[0].Name)
	assert.Equal(t, "p-12345", redacted.K8SAuths[0].AuthMethodAccessID)
	// Original struct must remain unmodified so runtime auth checks still work
	assert.Equal(t, fakeJWT, input.K8SAuths[0].K8STokenReviewerJwt)
}

func TestValidateHTTPSURL(t *testing.T) {
	valid, err := validateHTTPSURL("https://gw.example.com:8000/", "gateway")
	require.NoError(t, err)
	assert.Equal(t, "https://gw.example.com:8000", valid)

	for _, bad := range []string{
		"",
		"http://api.akeyless.io",
		"https://user:pass@api.akeyless.io",
		"https://api.akeyless.io?foo=bar",
		"https://api.akeyless.io#frag",
		"file:///etc/passwd",
		"https://",
	} {
		_, err := validateHTTPSURL(bad, "url")
		assert.Error(t, err, "expected error for %q", bad)
	}
}

func TestLookupTokenReviewerStatus_TLSAndNoStateLeak(t *testing.T) {
	var callCount int32
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&callCount, 1)
		switch n {
		case 1:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":{"authenticated":true,"user":{"username":"system:serviceaccount:default:reviewer"}}}`))
		case 2:
			// Simulate K8s 401 unauthorized response (no authenticated field)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"kind":"Status","status":"Failure","code":401}`))
		default:
			// Simulate redirect attempting to steal bearer token
			http.Redirect(w, r, "https://attacker.example/steal", http.StatusFound)
		}
	}))
	defer tlsServer.Close()

	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: tlsServer.Certificate().Raw,
	})
	caB64 := base64.StdEncoding.EncodeToString(certPEM)

	t.Run("Rejects untrusted self-signed certificate when CA cert is missing", func(t *testing.T) {
		_, err := lookupTokenReviewerStatus(tlsServer.URL+"/apis/authentication.k8s.io/v1/tokenreviews", KubeAuthConfig{
			Name:                "untrusted",
			K8SHost:             tlsServer.URL,
			K8STokenReviewerJwt: "jwt-1",
		})
		require.Error(t, err)
	})

	t.Run("Rejects plaintext HTTP endpoint before sending JWT", func(t *testing.T) {
		_, err := lookupTokenReviewerStatus("http://127.0.0.1:8080/apis/authentication.k8s.io/v1/tokenreviews", KubeAuthConfig{
			Name:                "plaintext",
			K8SHost:             "http://127.0.0.1:8080",
			K8STokenReviewerJwt: "jwt-secret",
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "https://")
	})

	t.Run("Verifies TLS with configured CA cert and does not leak auth state across calls", func(t *testing.T) {
		resp1, err1 := lookupTokenReviewerStatus(tlsServer.URL+"/apis/authentication.k8s.io/v1/tokenreviews", KubeAuthConfig{
			Name:                "valid",
			K8SHost:             tlsServer.URL,
			K8SCaCert:           caB64,
			K8STokenReviewerJwt: "jwt-good",
		})
		require.NoError(t, err1)
		assert.True(t, resp1.Status.Authenticated)
		assert.Equal(t, "system:serviceaccount:default:reviewer", resp1.Status.User.Username)

		// Second call fails with 401 — must NOT inherit Authenticated=true from first call
		resp2, err2 := lookupTokenReviewerStatus(tlsServer.URL+"/apis/authentication.k8s.io/v1/tokenreviews", KubeAuthConfig{
			Name:                "invalid",
			K8SHost:             tlsServer.URL,
			K8SCaCert:           caB64,
			K8STokenReviewerJwt: "jwt-bad",
		})
		require.Error(t, err2)
		assert.False(t, resp2.Status.Authenticated)
		assert.Empty(t, resp2.Status.User.Username)

		// Third call receives 302 redirect — must NOT follow redirect
		resp3, err3 := lookupTokenReviewerStatus(tlsServer.URL+"/apis/authentication.k8s.io/v1/tokenreviews", KubeAuthConfig{
			Name:                "redirected",
			K8SHost:             tlsServer.URL,
			K8SCaCert:           caB64,
			K8STokenReviewerJwt: "jwt-secret",
		})
		require.Error(t, err3)
		assert.Contains(t, err3.Error(), "HTTP 302")
		assert.False(t, resp3.Status.Authenticated)
	})
}

func TestLookupK8sAuthConfigs_RejectsPlaintextHTTP(t *testing.T) {
	called := false
	httpServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(http.StatusOK)
	}))
	defer httpServer.Close()

	origToken := options.Token
	options.Token = "t-SUPER-SECRET-TOKEN"
	defer func() { options.Token = origToken }()

	urlStr := httpServer.URL
	cluster := akeyless.GwClusterIdentity{
		ClusterUrl: &urlStr,
	}

	configs := lookupK8sAuthConfigs(cluster)
	assert.False(t, called, "HTTP gateway URL must not be contacted or sent bearer token")
	assert.Empty(t, configs.K8SAuths)
}

func TestRedactTokens(t *testing.T) {
	msg := "request failed for token t-FAKE-TOKEN-12345.abc on gateway"
	sanitized := redactTokens(msg)
	assert.False(t, strings.Contains(sanitized, "t-FAKE-TOKEN-12345"))
	assert.Contains(t, sanitized, redactedPlaceholder)
}
