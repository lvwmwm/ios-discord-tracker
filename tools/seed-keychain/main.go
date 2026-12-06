package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/byteness/keyring"
	"discord-tracker/tools/internal/session"
)

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", args...)
	os.Exit(1)
}

func main() {
	bundlePath := flag.String("bundle", "", "session bundle JSON file (required)")
	stateDir := flag.String("state-dir", "", "ipatool state directory (required)")
	flag.Parse()

	if *bundlePath == "" || *stateDir == "" {
		fmt.Fprintln(os.Stderr, "error: -bundle and -state-dir are required")
		os.Exit(2)
	}
	passphrase := os.Getenv("KEYCHAIN_PASSPHRASE")
	if passphrase == "" {
		passphrase = os.Getenv("IPATOOL_KEYCHAIN_PASSPHRASE")
	}
	if passphrase == "" {
		fail("KEYCHAIN_PASSPHRASE (or IPATOOL_KEYCHAIN_PASSPHRASE) environment variable is not set")
	}

	data, err := os.ReadFile(*bundlePath)
	if err != nil {
		fail("reading bundle: %v", err)
	}
	var bundle session.Bundle
	if err := json.Unmarshal(data, &bundle); err != nil {
		fail("parsing bundle: %v", err)
	}
	if bundle.Version != 1 {
		fail("unsupported bundle version %d", bundle.Version)
	}
	if bundle.Items["account"] == "" {
		fail("bundle has no 'account' item")
	}

	if err := os.MkdirAll(*stateDir, 0700); err != nil {
		fail("creating state directory: %v", err)
	}

	ring, err := keyring.Open(keyring.Config{
		AllowedBackends: []keyring.BackendType{keyring.FileBackend},
		ServiceName:     session.ServiceName,
		FileDir:         *stateDir,
		FilePasswordFunc: func(string) (string, error) {
			return passphrase, nil
		},
	})
	if err != nil {
		fail("opening file keychain: %v", err)
	}

	var seeded []string
	for key, encoded := range bundle.Items {
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			fail("decoding item %q: %v", key, err)
		}
		if err := ring.Set(keyring.Item{Key: key, Data: raw, Label: session.ServiceName}); err != nil {
			fail("storing item %q: %v", key, err)
		}
		seeded = append(seeded, key)
	}

	if bundle.Cookies != "" {
		raw, err := base64.StdEncoding.DecodeString(bundle.Cookies)
		if err != nil {
			fail("decoding cookies: %v", err)
		}
		if err := os.WriteFile(filepath.Join(*stateDir, "cookies"), raw, 0600); err != nil {
			fail("writing cookies: %v", err)
		}
	}

	sort.Strings(seeded)
	fmt.Printf("seeded items=%v cookies=%t\n", seeded, bundle.Cookies != "")
}
