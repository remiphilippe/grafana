package jwt

import (
	"crypto/mldsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/grafana/grafana/pkg/setting"
)

const (
	mldsaKeyID = "mldsa-key"
	rsaKeyID   = "rsa-key"
)

func generateMLDSAKey(t *testing.T, alg jose.SignatureAlgorithm) *mldsa.PrivateKey {
	t.Helper()

	params := map[jose.SignatureAlgorithm]mldsa.Parameters{
		jose.MLDSA44: mldsa.MLDSA44(),
		jose.MLDSA65: mldsa.MLDSA65(),
		jose.MLDSA87: mldsa.MLDSA87(),
	}[alg]
	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	return key
}

func signWithAlg(t *testing.T, alg jose.SignatureAlgorithm, key any, kid string, claims any) string {
	t.Helper()

	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid)
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	require.NoError(t, err)
	token, err := jwt.Signed(sig).Claims(claims).Serialize()
	require.NoError(t, err)
	return token
}

// mldsaJWKSScenario serves a JWKS holding one ML-DSA public key (an AKP JWK, RFC 9964)
// under mldsaKeyID and one RSA public key under rsaKeyID.
func mldsaJWKSScenario(t *testing.T, desc string, alg jose.SignatureAlgorithm, mldsaKey *mldsa.PrivateKey, fn scenarioFunc) {
	t.Helper()

	t.Run(desc, func(t *testing.T) {
		jwks := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: mldsaKey.PublicKey(), KeyID: mldsaKeyID, Algorithm: string(alg), Use: "sig"},
			{Key: rsaKeys[0].Public(), KeyID: rsaKeyID, Algorithm: string(jose.RS256), Use: "sig"},
		}}
		body, err := json.Marshal(jwks)
		require.NoError(t, err)
		require.Contains(t, string(body), `"kty":"AKP"`)

		ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(body)
		}))
		t.Cleanup(ts.Close)

		scenarioRunner(func(t *testing.T, sc scenarioContext) {
			sc.authJWTSvc.keySet.(*keySetHTTP).client = ts.Client()
			fn(t, sc)
		}, func(t *testing.T, cfg *setting.Cfg) {
			cfg.JWTAuth.JWKSetURL = ts.URL
		})(t)
	})
}

func TestVerifyMLDSAUsingJWKSetURL(t *testing.T) {
	for _, alg := range []jose.SignatureAlgorithm{jose.MLDSA44, jose.MLDSA65, jose.MLDSA87} {
		t.Run(string(alg), func(t *testing.T) {
			key := generateMLDSAKey(t, alg)

			mldsaJWKSScenario(t, "verifies a token signed with the key from the set", alg, key, func(t *testing.T, sc scenarioContext) {
				token := signWithAlg(t, alg, key, mldsaKeyID, jwt.Claims{Subject: subject})
				verifiedClaims, err := sc.authJWTSvc.Verify(sc.ctx, token)
				require.NoError(t, err)
				assert.Equal(t, subject, verifiedClaims["sub"])
				assert.True(t, HasSubClaim(token))
			})

			mldsaJWKSScenario(t, "rejects a token signed with another key under the same kid", alg, key, func(t *testing.T, sc scenarioContext) {
				otherKey := generateMLDSAKey(t, alg)
				token := signWithAlg(t, alg, otherKey, mldsaKeyID, jwt.Claims{Subject: subject})
				_, err := sc.authJWTSvc.Verify(sc.ctx, token)
				require.Error(t, err)
			})
		})
	}

	key := generateMLDSAKey(t, jose.MLDSA87)

	mldsaJWKSScenario(t, "rejects an ML-DSA token whose kid names an RSA key", jose.MLDSA87, key, func(t *testing.T, sc scenarioContext) {
		token := signWithAlg(t, jose.MLDSA87, key, rsaKeyID, jwt.Claims{Subject: subject})
		_, err := sc.authJWTSvc.Verify(sc.ctx, token)
		require.Error(t, err)
	})

	mldsaJWKSScenario(t, "rejects an RSA token whose kid names an ML-DSA key", jose.MLDSA87, key, func(t *testing.T, sc scenarioContext) {
		token := signWithAlg(t, jose.RS256, rsaKeys[0], mldsaKeyID, jwt.Claims{Subject: subject})
		_, err := sc.authJWTSvc.Verify(sc.ctx, token)
		require.Error(t, err)
	})

	mldsaJWKSScenario(t, "rejects a token whose ML-DSA parameter set differs from the key's", jose.MLDSA87, key, func(t *testing.T, sc scenarioContext) {
		otherKey := generateMLDSAKey(t, jose.MLDSA65)
		token := signWithAlg(t, jose.MLDSA65, otherKey, mldsaKeyID, jwt.Claims{Subject: subject})
		_, err := sc.authJWTSvc.Verify(sc.ctx, token)
		require.Error(t, err)
	})

	mldsaJWKSScenario(t, "still verifies an RSA token from the same set", jose.MLDSA87, key, func(t *testing.T, sc scenarioContext) {
		token := signWithAlg(t, jose.RS256, rsaKeys[0], rsaKeyID, jwt.Claims{Subject: subject})
		verifiedClaims, err := sc.authJWTSvc.Verify(sc.ctx, token)
		require.NoError(t, err)
		assert.Equal(t, subject, verifiedClaims["sub"])
	})
}
