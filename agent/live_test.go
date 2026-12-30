package main

import (
	"encoding/json"
	"io"
	"os"
	"testing"
	"time"
)

func TestLiveFeedClock(t *testing.T) {
	last := time.Now()
	if liveInterval != 5*time.Second || sampleDue(last, last.Add(55*time.Second), 0) || !sampleDue(last, last.Add(time.Minute), 0) {
		t.Fatal("idle cadence changed")
	}
	for viewers := 1; viewers <= maxViewers; viewers++ {
		if sampleDue(last, last.Add(time.Second), viewers) || !sampleDue(last, last.Add(liveInterval), viewers) {
			t.Fatal("a single live tick must suffice for all viewers")
		}
	}
}

func TestSharedFeedReplacesMinutesAndDropsClosedViewers(t *testing.T) {
	dir := t.TempDir()
	db, err := openStore(dir+"/db", false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// macOS test temporary paths can exceed sockaddr_un.sun_path.
	short, err := os.MkdirTemp("/tmp", "pw-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(short)
	path := short + "/live.sock"
	feed, err := startFeed(path)
	if err != nil {
		t.Fatal(err)
	}
	defer feed.listener.Close()
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0660 {
		t.Fatal("wrong feed permissions", err)
	}
	outputs := make([]*json.Decoder, 2)
	done := make(chan error, len(outputs))
	for index := range outputs {
		reader, writer := io.Pipe()
		defer reader.Close()
		outputs[index] = json.NewDecoder(reader)
		go func() {
			defer writer.Close()
			done <- watch(db, path, 0, writer)
		}()
		select {
		case conn := <-feed.joins:
			feed.viewers[conn] = true
		case <-time.After(2 * time.Second):
			t.Fatal("viewer did not connect")
		}
	}
	const start = 1800000000
	for _, offset := range []int64{0, 5, 10} {
		if err := record(db, "xray", "same", start+offset, map[string]counter{"id": {offset, 2 * offset}}, 0); err != nil {
			t.Fatal(err)
		}
		feed.notify(start + offset)
		for _, reader := range outputs {
			var frame struct {
				page
				Sampled int64 `json:"sampled"`
			}
			if err = reader.Decode(&frame); err != nil || frame.Sampled != start+offset || frame.More ||
				len(frame.Items) != 1 || frame.Items[0].Up != offset || frame.Items[0].Down != 2*offset {
				t.Fatal("invalid update", frame, err)
			}
		}
	}
	feed.notify(0)
	for range outputs {
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("failed collection was reported as live")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("viewer did not stop")
		}
	}
	feed.notify(start + 15)
	if len(feed.viewers) != 0 {
		t.Fatal("disconnected viewer still collecting")
	}
}

func TestInvalidWatchCommands(t *testing.T) {
	for _, cmd := range []string{"watch", "watch --since -1", "watch --since 1 more", "watch --interval 0"} {
		t.Setenv("SSH_ORIGINAL_COMMAND", cmd)
		if _, err := run([]string{"forced"}); err == nil {
			t.Fatal(cmd)
		}
	}
}
