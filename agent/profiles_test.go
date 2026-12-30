package main

import (
	"bytes"
	"os"
	"testing"
)

func TestProfileSnapshot(t *testing.T) {
	dir := t.TempDir() + "/"
	blob := bytes.Repeat([]byte{123}, 160)
	for file, b := range map[string][]byte{"checked": []byte("101\n"), "profiles": blob, "mapping": []byte(`{"Xray":{"phone":"first"},"Hysteria":{"new":"second"},"Secret":"ignore","Unit":"ignore"}`)} {
		if err := os.WriteFile(dir+file, b, 0600); err != nil {
			t.Fatal(err)
		}
	}
	data, rev, err := snapshot(dir, 105)
	if err != nil || !bytes.Equal(data, blob) || len(rev) != 64 {
		t.Fatal("snapshot missing")
	}
	if _, _, err = snapshot(dir, 252); err == nil {
		t.Fatal("stale data accepted")
	}
	cfg := withMapping(config{Secret: "kept", Unit: "test"}, dir)
	if cfg.Xray["phone"] != "first" || cfg.Hysteria["new"] != "second" || cfg.Secret != "kept" || cfg.Unit != "test" {
		t.Fatal("invalid mapping")
	}
}
