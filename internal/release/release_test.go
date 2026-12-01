package release

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/xbuyan/kinga/internal/delivery"
)

func key(t *testing.T) *btcec.PrivateKey {
	t.Helper()
	k, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return k
}

func pubHex(k *btcec.PrivateKey) string {
	return hex.EncodeToString(k.PubKey().SerializeCompressed())
}

const share = "kinga1-test-share-text"

func TestSeal_OwnerAcceptsWithGuardianKeyPinned(t *testing.T) {
	guardian, owner := key(t), key(t)
	rcpt, _, err := Check(guardian, pubHex(owner), "voice call plus a secret question")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	sealed, err := Seal(guardian, rcpt, share, time.Unix(1700000000, 0))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	env, err := delivery.Open(sealed, SigningKey(guardian), owner.PubKey().SerializeCompressed())
	if err != nil {
		t.Fatalf("owner should accept the release: %v", err)
	}
	if env.Share != share || env.IssuedAt != 1700000000 {
		t.Fatalf("unexpected envelope: %+v", env)
	}
}

func TestSeal_RejectedWhenAnotherKeyIsPinned(t *testing.T) {
	guardian, owner, stranger := key(t), key(t), key(t)
	rcpt, _, _ := Check(guardian, pubHex(owner), "x")
	sealed, err := Seal(guardian, rcpt, share, time.Now())
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	_, err = delivery.Open(sealed, SigningKey(stranger), owner.PubKey().SerializeCompressed())
	if !errors.Is(err, delivery.ErrWrongOwner) {
		t.Fatalf("want ErrWrongOwner, got %v", err)
	}
}

func TestSeal_RejectedByADifferentRecipient(t *testing.T) {
	guardian, owner, other := key(t), key(t), key(t)
	rcpt, _, _ := Check(guardian, pubHex(owner), "x")
	sealed, _ := Seal(guardian, rcpt, share, time.Now())
	_, err := delivery.Open(sealed, SigningKey(guardian), other.PubKey().SerializeCompressed())
	if !errors.Is(err, delivery.ErrWrongGuardian) {
		t.Fatalf("want ErrWrongGuardian, got %v", err)
	}
}

func TestCheck_RefusesWithoutVerifiedBy(t *testing.T) {
	guardian, owner := key(t), key(t)
	for _, vb := range []string{"", "   ", "\t"} {
		if _, _, err := Check(guardian, pubHex(owner), vb); !errors.Is(err, ErrNoVerifiedBy) {
			t.Fatalf("verified-by %q: want ErrNoVerifiedBy, got %v", vb, err)
		}
	}
}

func TestCheck_RefusesBadVerifiedBy(t *testing.T) {
	guardian, owner := key(t), key(t)
	for _, vb := range []string{"line one\nline two", strings.Repeat("a", maxVerifiedByLen+1)} {
		if _, _, err := Check(guardian, pubHex(owner), vb); !errors.Is(err, ErrBadVerifiedBy) {
			t.Fatalf("want ErrBadVerifiedBy, got %v", err)
		}
	}
}

func TestCheck_RefusesBadOwnerKeys(t *testing.T) {
	guardian := key(t)
	bad := []string{"", "zz", strings.Repeat("ab", 32), strings.Repeat("00", 33)}
	for _, k := range bad {
		if _, _, err := Check(guardian, k, "x"); !errors.Is(err, ErrBadOwnerKey) {
			t.Fatalf("key %q: want ErrBadOwnerKey, got %v", k, err)
		}
	}
}

func TestCheck_RefusesTheGuardiansOwnKey(t *testing.T) {
	guardian := key(t)
	if _, _, err := Check(guardian, pubHex(guardian), "x"); !errors.Is(err, ErrOwnerKeyIsSelf) {
		t.Fatalf("want ErrOwnerKeyIsSelf, got %v", err)
	}
}

func TestNote_NamesVerificationAndRecipientButNotTheShare(t *testing.T) {
	guardian, owner := key(t), key(t)
	rcpt, note, err := Check(guardian, " "+pubHex(owner)+"\n", "  met in person  ")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !bytes.Equal(rcpt, owner.PubKey().SerializeCompressed()) {
		t.Fatalf("recipient key was not parsed back to the owner's key")
	}
	if !strings.Contains(note, "met in person") || !strings.Contains(note, pubHex(owner)) || strings.Contains(note, share) {
		t.Fatalf("unexpected note: %q", note)
	}
}
