package main

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/xbuyan/kinga/internal/keysend"
	"github.com/xbuyan/kinga/internal/shamir"
	"github.com/xbuyan/kinga/internal/shareformat"
)

func defaultLndDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".lnd")
}

func expandHome(p string) string {
	if p == "~" || strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}

func lndConfig(host, dir, network string) keysend.Config {
	dir = expandHome(dir)
	return keysend.Config{
		Host:         host,
		TLSCertPath:  filepath.Join(dir, "tls.cert"),
		MacaroonPath: filepath.Join(dir, "data", "chain", "bitcoin", network, "admin.macaroon"),
	}
}

// canonicalShare validates a share string of either kind and returns it
// in canonical form.
func canonicalShare(text string) (canonical string, s shamir.Share, isPassphrase bool, err error) {
	lower := strings.ToLower(strings.TrimSpace(text))
	if strings.HasPrefix(lower, shareformat.PassphrasePrefix) {
		sh, id, derr := shareformat.DecodePassphrase(text)
		if derr != nil {
			return "", shamir.Share{}, true, derr
		}
		c, eerr := shareformat.EncodePassphrase(sh, id)
		return c, sh, true, eerr
	}
	sh, id, derr := shareformat.Decode(text)
	if derr != nil {
		return "", shamir.Share{}, false, derr
	}
	c, eerr := shareformat.Encode(sh, id)
	return c, sh, false, eerr
}
