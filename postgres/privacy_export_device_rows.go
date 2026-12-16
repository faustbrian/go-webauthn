package postgres

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

// Work permits 256 rows per query. Reserve the last row as an overflow witness;
// three complete partitions must fit independently, never truncate a subject.
const privacyDeviceMaximumRows = 255

type privacyDeviceCurrent struct {
	rp, digest string
	valid      bool
}

type privacyDeviceOrigin struct {
	rp, digest string
	valid      bool
	createdAt  *int64
}

// Both real WorkRows and native pgx integration rows satisfy this consumption
// boundary. It carries no query, cut, stage or transaction authority.
type privacyDeviceRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

func readPrivacyDeviceCurrent(rows privacyDeviceRows) ([]privacyDeviceCurrent, error) {
	defer rows.Close()
	var current []privacyDeviceCurrent
	for rows.Next() {
		if len(current) == privacyDeviceMaximumRows {
			return nil, identity.UnavailableError{}
		}
		var row privacyDeviceCurrent
		if err := rows.Scan(&row.rp, &row.digest, &row.valid); err != nil {
			return nil, identity.UnavailableError{}
		}
		current = append(current, row)
	}
	if rows.Err() != nil {
		return nil, identity.UnavailableError{}
	}
	return current, nil
}

func readPrivacyDeviceOrigins(rows privacyDeviceRows) ([]privacyDeviceOrigin, error) {
	defer rows.Close()
	var origins []privacyDeviceOrigin
	for rows.Next() {
		if len(origins) == privacyDeviceMaximumRows {
			return nil, identity.UnavailableError{}
		}
		var row privacyDeviceOrigin
		if err := rows.Scan(&row.rp, &row.digest, &row.valid, &row.createdAt); err != nil {
			return nil, identity.UnavailableError{}
		}
		origins = append(origins, row)
	}
	if rows.Err() != nil {
		return nil, identity.UnavailableError{}
	}
	return origins, nil
}

func encodePrivacyDeviceExportRows(current []privacyDeviceCurrent, standalone, passkey []privacyDeviceOrigin) ([]byte, error) {
	if len(current) > privacyDeviceMaximumRows || len(standalone) > privacyDeviceMaximumRows || len(passkey) > privacyDeviceMaximumRows {
		return nil, identity.UnavailableError{}
	}
	type nativeKey struct{ rp, digest string }
	remaining := make(map[nativeKey]struct{}, len(current))
	for _, row := range current {
		if !row.valid {
			return nil, identity.UnavailableError{}
		}
		if _, err := privacyDevicePortableID(row.rp, row.digest); err != nil {
			return nil, err
		}
		key := nativeKey{row.rp, row.digest}
		if _, duplicate := remaining[key]; duplicate {
			return nil, identity.UnavailableError{}
		}
		remaining[key] = struct{}{}
	}
	type portableRow struct {
		ID        string `json:"id"`
		Kind      string `json:"kind"`
		CreatedAt string `json:"created_at"`
	}
	var projected []portableRow
	for partition, origins := range [][]privacyDeviceOrigin{standalone, passkey} {
		for _, row := range origins {
			key := nativeKey{row.rp, row.digest}
			if _, exists := remaining[key]; !exists || !row.valid || row.createdAt == nil {
				return nil, identity.UnavailableError{}
			}
			at := time.UnixMicro(*row.createdAt).UTC()
			if at.Year() < 1 || at.Year() > 9999 {
				return nil, identity.UnavailableError{}
			}
			delete(remaining, key)
			if partition == 0 {
				id, err := privacyDevicePortableID(row.rp, row.digest)
				if err != nil {
					return nil, err
				}
				projected = append(projected, portableRow{ID: id, Kind: "webauthn", CreatedAt: at.Format(time.RFC3339Nano)})
			}
		}
	}
	if len(remaining) != 0 {
		return nil, identity.UnavailableError{}
	}
	if len(projected) == 0 {
		return nil, nil
	}
	slices.SortFunc(projected, func(a, b portableRow) int { return strings.Compare(a.ID, b.ID) })
	for i := 1; i < len(projected); i++ {
		if projected[i-1].ID == projected[i].ID {
			return nil, identity.UnavailableError{}
		}
	}
	return json.Marshal(projected)
}

// V1's first portable standalone IDs domain-separate the exact case-preserved
// native RP and the existing SHA-256 credential target. Both byte strings use
// uint32 big-endian length framing; neither raw RP nor credential ID is emitted.
// Native targetID alone is insufficient because credential IDs are RP-scoped.
// There are no earlier portable standalone IDs to reinterpret or migrate.
func privacyDevicePortableID(rp, target string) (string, error) {
	if len(rp) == 0 || len(rp) > 253 || !utf8.ValidString(rp) || strings.IndexFunc(rp, unicode.IsControl) != -1 {
		return "", identity.UnavailableError{}
	}
	digest, err := base64.RawURLEncoding.DecodeString(target)
	if err != nil || len(digest) != sha256.Size || base64.RawURLEncoding.EncodeToString(digest) != target {
		return "", identity.UnavailableError{}
	}
	frame := []byte("webauthn/privacy-device-id/v1\x00")
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(rp))) // #nosec G115 -- rp was checked to be at most 253 bytes above.
	frame = append(frame, rp...)
	frame = binary.BigEndian.AppendUint32(frame, uint32(len(digest))) // #nosec G115 -- digest was checked to be exactly sha256.Size bytes above.
	frame = append(frame, digest...)
	id := sha256.Sum256(frame)
	return base64.RawURLEncoding.EncodeToString(id[:]), nil
}
