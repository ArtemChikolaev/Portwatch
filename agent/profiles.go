package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"
)

const syncRoot = "/run/portwatch-sync/"

func snapshot(dir string, now int64) ([]byte, string, error) {
	timestamp, err := os.ReadFile(dir + "checked")
	if err != nil {
		return nil, "", err
	}
	checked, err := strconv.ParseInt(strings.TrimSpace(string(timestamp)), 10, 64)
	if err != nil || checked <= 0 || checked > now+5 || now-checked > 150 {
		return nil, "", errors.New("profile snapshot stale")
	}
	blob, err := os.ReadFile(dir + "profiles")
	if err != nil || len(blob) < 60 || len(blob) > 4<<20 {
		return nil, "", errors.New("invalid snapshot")
	}
	digest := sha256.Sum256(blob)
	return blob, hex.EncodeToString(digest[:]), nil
}

func profileData() ([]byte, string, error) {
	return snapshot(syncRoot, time.Now().Unix())
}

func withMapping(cfg config, dir string) config {
	data, err := os.ReadFile(dir + "mapping")
	if err != nil {
		return cfg
	}
	var mapping struct{ Xray, Hysteria map[string]string }
	if json.Unmarshal(data, &mapping) != nil || mapping.Xray == nil || mapping.Hysteria == nil {
		return cfg
	}
	cfg.Xray, cfg.Hysteria = mapping.Xray, mapping.Hysteria
	return cfg
}
