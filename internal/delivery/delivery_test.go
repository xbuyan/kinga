package delivery

import (
	"errors"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

const testShare = "kinga1-0337-4708-fff7-719d-d5ff-d241-0c14-91f9-3f1a-5e38-20c1-614e-9d84-23d7-b2"

func xonly(k *btcec.PrivateKey) []byte { return schnorr.SerializePubKey(k.PubKey()) }
func comp(k *btcec.PrivateKey) []byte  { return k.PubKey().SerializeCompressed() }

func newKey(t *testing.T) *btcec.PrivateKey {
	t.Helper()
	k, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sealed(t *testing.T) ([]byte, *btcec.PrivateKey, *btcec.PrivateKey) {
	t.Helper()
	owner, guardian := newKey(t), newKey(t)
	data, err := Seal(owner, comp(guardian), testShare, 1700000000)
	if err != nil {
		t.Fatal(err)
	}
	return data, owner, guardian
}

func TestSealOpen_RoundTrip(t *testing.T) {
	data, owner, guardian := sealed(t)
	env, err := Open(data, xonly(owner), comp(guardian))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	if env.Share != testShare || env.IssuedAt != 1700000000 {
		t.Errorf("wrong contents: %+v", env)
	}
}

func TestOpen_LegacyShareIsNotAnEnvelope(t *testing.T) {
	_, err := Open([]byte(testShare), xonly(newKey(t)), comp(newKey(t)))
	if !errors.Is(err, ErrNotEnvelope) {
		t.Fatalf("want ErrNotEnvelope, got %v", err)
	}
}

func TestOpen_RejectsWrongOwner(t *testing.T) {
	data, _, guardian := sealed(t)
	_, err := Open(data, xonly(newKey(t)), comp(guardian))
	if !errors.Is(err, ErrWrongOwner) {
		t.Fatalf("want ErrWrongOwner, got %v", err)
	}
}

func TestOpen_RejectsWrongGuardian(t *testing.T) {
	data, owner, _ := sealed(t)
	_, err := Open(data, xonly(owner), comp(newKey(t)))
	if !errors.Is(err, ErrWrongGuardian) {
		t.Fatalf("want ErrWrongGuardian, got %v", err)
	}
}

func TestOpen_RejectsTamperedShare(t *testing.T) {
	data, owner, guardian := sealed(t)
	data[len(data)-sigLen-1] ^= 0x01
	_, err := Open(data, xonly(owner), comp(guardian))
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
}

func TestOpen_RejectsTamperedSignature(t *testing.T) {
	data, owner, guardian := sealed(t)
	data[len(data)-33] ^= 0x01
	_, err := Open(data, xonly(owner), comp(guardian))
	if !errors.Is(err, ErrBadSignature) {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
}

func TestOpen_RejectsTruncatedAndPaddedInput(t *testing.T) {
	data, owner, guardian := sealed(t)
	padded := append(append([]byte(nil), data...), 0)
	for name, in := range map[string][]byte{"truncated": data[:len(data)-1], "padded": padded} {
		if _, err := Open(in, xonly(owner), comp(guardian)); !errors.Is(err, ErrMalformed) {
			t.Errorf("%s: want ErrMalformed, got %v", name, err)
		}
	}
}

func TestSeal_UsesFreshDeliveryIDs(t *testing.T) {
	owner, guardian := newKey(t), newKey(t)
	a, errA := Seal(owner, comp(guardian), testShare, 1)
	b, errB := Seal(owner, comp(guardian), testShare, 1)
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	ea, errA := Open(a, xonly(owner), comp(guardian))
	eb, errB := Open(b, xonly(owner), comp(guardian))
	if errA != nil || errB != nil {
		t.Fatal(errA, errB)
	}
	if ea.DeliveryID == eb.DeliveryID {
		t.Fatal("two deliveries share a delivery ID")
	}
}

func TestSeal_RejectsBadInput(t *testing.T) {
	owner, good := newKey(t), comp(newKey(t))
	cases := map[string]struct {
		guardian []byte
		share    string
	}{
		"short guardian key":   {good[:32], testShare},
		"invalid guardian key": {make([]byte, 33), testShare},
		"empty share":          {good, ""},
		"oversized share":      {good, strings.Repeat("a", maxShareLen+1)},
	}
	for name, c := range cases {
		if _, err := Seal(owner, c.guardian, c.share, 1); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
