package session

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const ServiceName = "ipatool-auth.service"

var ItemKeys = []string{"account", "anisette-v4", "kbsync-v1"}

type Bundle struct {
	Version int               `json:"version"`
	Items   map[string]string `json:"items"`
	Cookies string            `json:"cookies,omitempty"`
}

func ResolveStateDir(home string) (string, error) {
	legacy := filepath.Join(home, ".ipatool")
	state := legacy

	for _, variable := range []string{"XDG_STATE_HOME", "XDG_DATA_HOME"} {
		if base := os.Getenv(variable); filepath.IsAbs(base) {
			state = filepath.Join(base, "ipatool")
			break
		}
	}

	info, err := os.Stat(legacy)
	if err != nil && !os.IsNotExist(err) {
		return "", fmt.Errorf("could not read legacy state directory metadata: %w", err)
	}
	if err == nil && info.IsDir() {
		relative, err := filepath.Rel(legacy, state)
		if err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return legacy, nil
		}
		if _, err := os.Stat(state); err == nil || !os.IsNotExist(err) {
			return legacy, nil
		}
		if err := os.MkdirAll(filepath.Dir(state), 0700); err != nil {
			return legacy, nil
		}
		if err := os.Rename(legacy, state); err != nil {
			return legacy, nil
		}
		return state, nil
	}

	if err := os.MkdirAll(state, 0700); err != nil {
		return "", fmt.Errorf("failed to create state directory: %w", err)
	}
	return state, nil
}
