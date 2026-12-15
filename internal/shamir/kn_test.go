package shamir

import (
	"bytes"
	"errors"
	"testing"
)

// subsets calls fn with every k-sized subset of shares.
func subsets(shares []Share, k int, fn func([]Share)) {
	var rec func(start int, cur []Share)
	rec = func(start int, cur []Share) {
		if len(cur) == k {
			fn(append([]Share(nil), cur...))
			return
		}
		for i := start; i < len(shares); i++ {
			rec(i+1, append(cur, shares[i]))
		}
	}
	rec(0, nil)
}

func TestSplitKN_EveryKSubsetReconstructs(t *testing.T) {
	secret := []byte("0123456789abcdef")
	for _, c := range []struct{ k, n int }{{2, 2}, {2, 3}, {3, 5}, {4, 7}, {5, 8}} {
		shares, err := SplitKN(secret, c.k, c.n)
		if err != nil || len(shares) != c.n {
			t.Fatalf("SplitKN(%d,%d): %d shares, err %v", c.k, c.n, len(shares), err)
		}
		count := 0
		subsets(shares, c.k, func(sub []Share) {
			count++
			got, err := CombineK(sub, c.k)
			if err != nil || !bytes.Equal(got, secret) {
				t.Fatalf("%d-of-%d subset failed: got %x err %v", c.k, c.n, got, err)
			}
		})
		if count == 0 {
			t.Fatalf("%d-of-%d: no subsets tested", c.k, c.n)
		}
	}
}

func TestSplitKN_FewerThanKDoesNotReconstruct(t *testing.T) {
	secret := []byte("0123456789abcdef")
	shares, err := SplitKN(secret, 3, 5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CombineK(shares[:2], 3); err == nil {
		t.Fatal("CombineK accepted 2 shares for k=3")
	}
	// Interpolating k-1 shares as if k were k-1 yields a value, but not
	// the secret: this is why k must be known and checked.
	got, err := CombineK(shares[:2], 2)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, secret) {
		t.Fatal("2 shares of a 3-of-5 set recovered the secret")
	}
}

func TestCombineK_RejectsMoreThanKShares(t *testing.T) {
	shares, _ := SplitKN([]byte("secret-bytes-123"), 3, 5)
	if _, err := CombineK(shares[:4], 3); err == nil {
		t.Fatal("CombineK accepted 4 shares for k=3")
	}
}

func TestSplitKN_RejectsBadParams(t *testing.T) {
	s := []byte("x")
	for _, c := range []struct{ k, n int }{{1, 3}, {0, 3}, {-1, 3}, {4, 3}, {2, 256}, {2, 0}} {
		if _, err := SplitKN(s, c.k, c.n); !errors.Is(err, ErrInvalidParams) {
			t.Errorf("SplitKN(k=%d,n=%d) err = %v, want ErrInvalidParams", c.k, c.n, err)
		}
	}
	if _, err := SplitKN(nil, 2, 3); err == nil {
		t.Error("SplitKN accepted an empty secret")
	}
	if _, err := CombineK(nil, 1); !errors.Is(err, ErrInvalidParams) {
		t.Errorf("CombineK k=1 err = %v, want ErrInvalidParams", err)
	}
}

func TestSplitKN_MaxShares(t *testing.T) {
	secret := []byte("0123456789abcdef")
	shares, err := SplitKN(secret, 2, MaxShares)
	if err != nil || len(shares) != MaxShares {
		t.Fatalf("SplitKN(2,%d): %d shares, err %v", MaxShares, len(shares), err)
	}
	got, err := CombineK([]Share{shares[0], shares[MaxShares-1]}, 2)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("max-n recombine failed: %x %v", got, err)
	}
}

func TestSplit_WrapperIsTwoOfThree(t *testing.T) {
	secret := []byte("0123456789abcdef")
	shares, err := Split(secret)
	if err != nil || len(shares) != 3 {
		t.Fatalf("Split: %d shares, err %v", len(shares), err)
	}
	got, err := CombineK(shares[1:], 2)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("Split output not a 2-of-3 set: %x %v", got, err)
	}
}
