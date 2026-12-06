package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/byteness/keyring"
	"discord-tracker/tools/internal/session"
)

func main() {
	out := flag.String("out", "", "output bundle file path (required)")
	stateDirFlag := flag.String("state-dir", "", "ipatool state directory override")
	force := flag.Bool("force", false, "overwrite output file if it exists")
	flag.Parse()

	if *out == "" {
		fmt.Fprintln(os.Stderr, "error: -out is required")
		os.Exit(2)
	}
	if _, err := os.Stat(*out); err == nil && !*force {
		fmt.Fprintf(os.Stderr, "error: %s exists (use -force to overwrite)\n", *out)
		os.Exit(1)
	}

	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	stateDir := *stateDirFlag
	if stateDir == "" {
		stateDir, err = session.ResolveStateDir(home)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
	}

	passphrase := os.Getenv("KEYCHAIN_PASSPHRASE")
	if passphrase == "" {
		passphrase = os.Getenv("IPATOOL_KEYCHAIN_PASSPHRASE")
	}
	ring, err := keyring.Open(keyring.Config{
		AllowedBackends: []keyring.BackendType{
			keyring.SecretServiceBackend,
			keyring.FileBackend,
		},
		ServiceName: session.ServiceName,
		FileDir:     stateDir,
		FilePasswordFunc: func(string) (string, error) {
			if passphrase != "" {
				return passphrase, nil
			}
			return "", errors.New("set KEYCHAIN_PASSPHRASE or run where Secret Service is available")
		},
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: opening keyring:", err)
		os.Exit(1)
	}

	bundle := session.Bundle{Version: 1, Items: map[string]string{}}
	var exported []string
	for _, key := range session.ItemKeys {
		item, err := ring.Get(key)
		if errors.Is(err, keyring.ErrKeyNotFound) {
			if key == "account" {
				fmt.Fprintln(os.Stderr, "error: no ipatool 'account' item found; run `ipatool auth login` first")
				os.Exit(1)
			}
			continue
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "error: reading %q: %v\n", key, err)
			os.Exit(1)
		}
		bundle.Items[key] = base64.StdEncoding.EncodeToString(item.Data)
		exported = append(exported, key)
	}

	cookiesPresent := false
	if data, err := os.ReadFile(filepath.Join(stateDir, "cookies")); err == nil {
		bundle.Cookies = base64.StdEncoding.EncodeToString(data)
		cookiesPresent = true
	}

	encoded, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	encoded = append(encoded, '\n')
	if err := os.WriteFile(*out, encoded, 0600); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	sort.Strings(exported)
	fmt.Printf("exported items=%v cookies=%t bytes=%d sha256=%x\n",
		exported, cookiesPresent, len(encoded), sha256.Sum256(encoded))
	fmt.Println("WARNING: this file contains live ipatool session credentials.")
	fmt.Println("Do not commit, share, or paste it anywhere except the IPATOOL_SESSION_B64 Actions secret.")
}
