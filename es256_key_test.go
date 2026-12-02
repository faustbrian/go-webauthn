package webauthn

import (
	"bytes"
	"crypto/elliptic"
	"errors"
	"math/big"
	"testing"
)

func TestES256KeyAcceptsOnlyP256CurvePoints(t *testing.T) {
	t.Parallel()

	params := elliptic.P256().Params()
	coordinate := func(value *big.Int) []byte { return value.FillBytes(make([]byte, 32)) }
	coseKey := func(x, y []byte) map[any]any {
		return map[any]any{
			uint64(1): uint64(2), uint64(3): int64(-7), int64(-1): uint64(1),
			int64(-2): x, int64(-3): y,
		}
	}
	gx, gy := coordinate(params.Gx), coordinate(params.Gy)
	offCurveY := coordinate(new(big.Int).Add(params.Gy, big.NewInt(1)))
	zero := make([]byte, 32)

	for name, test := range map[string]struct {
		x, y  []byte
		valid bool
	}{
		"generator point":  {x: gx, y: gy, valid: true},
		"y plus one":       {x: gx, y: offCurveY},
		"x equal to prime": {x: coordinate(params.P), y: gy},
		"point at origin":  {x: zero, y: zero},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			key, err := es256Key(coseKey(test.x, test.y))
			if test.valid {
				if err != nil {
					t.Fatalf("es256Key error = %v", err)
				}
				encoded, err := key.Bytes()
				if err != nil || key.Curve != elliptic.P256() || !bytes.Equal(encoded, append(append([]byte{4}, gx...), gy...)) {
					t.Fatalf("es256Key returned %v (%v), want the P-256 generator", key, err)
				}
				return
			}
			var invalid Invalid
			if key != nil || !errors.As(err, &invalid) || invalid.Field != "cose_point" {
				t.Fatalf("es256Key = (%v, %v), want nil and Invalid{Field: cose_point}", key, err)
			}
		})
	}
}
