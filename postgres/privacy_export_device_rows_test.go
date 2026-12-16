package postgres

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	kernel "github.com/faustbrian/go-identity/postgres"
)

func deviceRowFixture(rp string) (privacyDeviceCurrent, privacyDeviceOrigin) {
	digest := sha256.Sum256([]byte("synthetic-native-device"))
	id := base64.RawURLEncoding.EncodeToString(digest[:])
	at := time.Date(2026, 12, 1, 2, 3, 4, 123456000, time.UTC).UnixMicro()
	return privacyDeviceCurrent{rp: rp, digest: id, valid: true}, privacyDeviceOrigin{rp: rp, digest: id, valid: true, createdAt: &at}
}

func TestPrivacyDeviceOwnerRequiresOriginalWork(t *testing.T) {
	for _, duration := range []time.Duration{0, -time.Second, time.Minute + time.Nanosecond} {
		if p, err := NewDevicePrivacyExportContributor(DevicePrivacyExportConfig{MaximumDuration: duration}); err == nil || p != nil {
			t.Fatal("accepted unbounded owner configuration")
		}
	}
	p, err := NewDevicePrivacyExportContributor(DevicePrivacyExportConfig{MaximumDuration: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	for _, owner := range []*DevicePrivacyExportContributor{nil, {}, p} {
		if cut, err := owner.CapturePrivacyExportCut(t.Context(), kernel.PrivacyExportCutWork{}); err == nil || cut != 0 {
			t.Fatal("captured cut outside original native Work")
		}
		if fragment, err := owner.CapturePrivacyExportFragment(t.Context(), kernel.PrivacyExportFragmentWork{}); err == nil || fragment != (kernel.PrivacyExportFragmentCapture{}) {
			t.Fatal("staged a fragment outside original native Work")
		}
	}
}

func TestPrivacyDeviceRowsKeepDistinctRPDevicesAndOnlyClosedFields(t *testing.T) {
	first, sourceA := deviceRowFixture("Example.COM")
	second, sourceB := deviceRowFixture("other.example")
	third, sourceC := deviceRowFixture("passkey.example")
	current := []privacyDeviceCurrent{first, second, third}
	got, err := encodePrivacyDeviceExportRows(current, []privacyDeviceOrigin{sourceA, sourceB}, []privacyDeviceOrigin{sourceC})
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]string
	if json.Unmarshal(got, &rows) != nil || len(rows) != 2 || rows[0]["id"] >= rows[1]["id"] || rows[0]["id"] == first.digest || rows[0]["id"] == rows[1]["id"] {
		t.Fatal("same native credential target across RPs lost distinct stable portable identity")
	}
	for _, row := range rows {
		if len(row) != 3 || len(row["id"]) != 43 || row["kind"] != "webauthn" || row["created_at"] != "2026-12-01T02:03:04.123456Z" {
			t.Fatal("projection changed the closed portable device contract")
		}
	}
	repeated, err := encodePrivacyDeviceExportRows([]privacyDeviceCurrent{third, second, first}, []privacyDeviceOrigin{sourceB, sourceA}, []privacyDeviceOrigin{sourceC})
	if err != nil || !bytes.Equal(got, repeated) || bytes.Contains(got, []byte("Example.COM")) || bytes.Contains(got, []byte(first.digest)) {
		t.Fatal("portable projection leaked scope material or changed on an equivalent repeat", err)
	}
	lower, _ := deviceRowFixture("example.com")
	upperID, err := privacyDevicePortableID(first.rp, first.digest)
	if err != nil || upperID != "oP6WryiDXCTLp5nd4YrXETsAPI2BmU9hOPU1sVd7xnA" {
		t.Fatal("V1 frame differs from the independent big-endian/Ruby SHA-256 vector", err)
	}
	lowerID, err := privacyDevicePortableID(lower.rp, lower.digest)
	if err != nil || upperID == lowerID {
		t.Fatal("portable ID silently case-folded authoritative RP scope")
	}
}

func TestPrivacyDeviceRowsRequireCompleteUniqueCommittedOrigin(t *testing.T) {
	current, source := deviceRowFixture("example.com")
	for name, tc := range map[string]struct {
		current    []privacyDeviceCurrent
		standalone []privacyDeviceOrigin
		passkey    []privacyDeviceOrigin
	}{
		"unmapped current":     {current: []privacyDeviceCurrent{current}},
		"orphan origin":        {standalone: []privacyDeviceOrigin{source}},
		"duplicate current":    {current: []privacyDeviceCurrent{current, current}, standalone: []privacyDeviceOrigin{source}},
		"duplicate origin":     {current: []privacyDeviceCurrent{current}, standalone: []privacyDeviceOrigin{source, source}},
		"contradictory owners": {current: []privacyDeviceCurrent{current}, standalone: []privacyDeviceOrigin{source}, passkey: []privacyDeviceOrigin{source}},
	} {
		t.Run(name, func(t *testing.T) {
			if data, err := encodePrivacyDeviceExportRows(tc.current, tc.standalone, tc.passkey); err == nil || data != nil {
				t.Fatal("unproved native provenance became portable data or absence")
			}
		})
	}
	for _, otherOnly := range []bool{false, true} {
		var records []privacyDeviceCurrent
		var other []privacyDeviceOrigin
		if otherOnly {
			records, other = []privacyDeviceCurrent{current}, []privacyDeviceOrigin{source}
		}
		if data, err := encodePrivacyDeviceExportRows(records, nil, other); err != nil || data != nil {
			t.Fatal("exact empty/confirmed-other partition did not remain empty", err)
		}
	}
	for name, mutate := range map[string]func(*privacyDeviceCurrent, *privacyDeviceOrigin){
		"invalid current":    func(c *privacyDeviceCurrent, _ *privacyDeviceOrigin) { c.valid = false },
		"invalid provenance": func(_ *privacyDeviceCurrent, s *privacyDeviceOrigin) { s.valid = false },
		"missing receipt":    func(_ *privacyDeviceCurrent, s *privacyDeviceOrigin) { s.createdAt = nil },
		"wrong RP":           func(_ *privacyDeviceCurrent, s *privacyDeviceOrigin) { s.rp = "foreign.example" },
		"wrong digest":       func(_ *privacyDeviceCurrent, s *privacyDeviceOrigin) { s.digest = "unproved" },
	} {
		t.Run(name, func(t *testing.T) {
			c, s := current, source
			mutate(&c, &s)
			if data, err := encodePrivacyDeviceExportRows([]privacyDeviceCurrent{c}, []privacyDeviceOrigin{s}, nil); err == nil || data != nil {
				t.Fatal("contradictory native facts became portable data or absence")
			}
		})
	}
}
