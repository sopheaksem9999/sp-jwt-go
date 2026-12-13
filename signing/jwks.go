package signing

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"math/big"
)

// Member order matches PHP's JwksFormatter (kty, use, kid, alg, then key members).
type jwkRSA struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type jwkEC struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwkOKP struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Crv string `json:"crv"`
	X   string `json:"x"`
}

// FormatJWKS renders the public JWKS document {"keys":[...]}. Only public
// members are ever read, so private material cannot leak through it.
func FormatJWKS(keys []*Key) ([]byte, error) {
	list := make([]any, 0, len(keys))
	for _, k := range keys {
		switch p := k.Public.(type) {
		case *rsa.PublicKey:
			list = append(list, jwkRSA{"RSA", "sig", k.KID, string(k.Alg), b64.EncodeToString(p.N.Bytes()), b64.EncodeToString(big.NewInt(int64(p.E)).Bytes())})
		case *ecdsa.PublicKey:
			// Uncompressed point: 0x04 || X || Y, each coordinate curve-size wide.
			pt, err := p.Bytes()
			if err != nil {
				return nil, fmt.Errorf("signing: key [%s] cannot be published", k.KID)
			}
			n := (len(pt) - 1) / 2
			list = append(list, jwkEC{"EC", "sig", k.KID, string(k.Alg), p.Curve.Params().Name, b64.EncodeToString(pt[1 : 1+n]), b64.EncodeToString(pt[1+n:])})
		case ed25519.PublicKey:
			list = append(list, jwkOKP{"OKP", "sig", k.KID, string(k.Alg), "Ed25519", b64.EncodeToString(p)})
		default:
			return nil, fmt.Errorf("signing: key [%s] has an unpublishable type", k.KID)
		}
	}
	return json.Marshal(struct {
		Keys []any `json:"keys"`
	}{list})
}
