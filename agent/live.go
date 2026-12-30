package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"time"
)

const (
	livePath     = "/var/lib/portwatch/live.sock"
	liveInterval = 5 * time.Second
	maxViewers   = 4
)

// The collector owns this socket in the setgid portwatch-read directory.
// Only wake up readers after both sources have committed. No client can
// request a faster sample, issue a query to the VPN, or stall collection.
type liveFeed struct {
	listener net.Listener
	joins    chan net.Conn
	viewers  map[net.Conn]bool
}

func startFeed(path string) (*liveFeed, error) {
	if file, err := os.Lstat(path); err == nil {
		if file.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("unexpected live path")
		}
		if err = os.Remove(path); err != nil {
			return nil, err
		}
	}
	listener, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(path, 0660); err != nil {
		listener.Close()
		return nil, err
	}
	feed := &liveFeed{listener, make(chan net.Conn, maxViewers), make(map[net.Conn]bool)}
	go func() {
		defer close(feed.joins)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			select {
			case feed.joins <- conn:
			default:
				conn.Close()
			}
		}
	}()
	return feed, nil
}

func (f *liveFeed) notify(at int64) {
	for conn := range f.viewers {
		conn.SetWriteDeadline(time.Now().Add(50 * time.Millisecond))
		if err := json.NewEncoder(conn).Encode(at); err != nil {
			conn.Close()
			delete(f.viewers, conn)
		}
	}
}

// A single clock for all viewers, including after reconnects. A viewer
// arriving between ticks must never cause a burst of collections.
func (f *liveFeed) loop(sample func() bool) {
	ticker := time.NewTicker(liveInterval)
	defer ticker.Stop()
	last := time.Now()
	sample()
	for {
		select {
		case conn, ok := <-f.joins:
			if !ok {
				return
			}
			if len(f.viewers) >= maxViewers {
				conn.Close()
			} else {
				f.viewers[conn] = true
			}
		case <-ticker.C:
			now := time.Now()
			if !sampleDue(last, now, len(f.viewers)) {
				continue
			}
			last = now
			if sample() {
				f.notify(time.Now().Unix())
			} else {
				f.notify(0)
			}
		}
	}
}

func sampleDue(last, now time.Time, viewers int) bool {
	interval := collectionInterval
	if viewers > 0 {
		interval = liveInterval
	}
	// Ignore queued ticks after a slow probe. Allow minor scheduler jitter.
	return now.Sub(last) >= interval-250*time.Millisecond
}

// The restricted SSH command only has read access to the existing store.
// Each line is a complete, replayable page of changed minute buckets.
func watch(db *sql.DB, path string, cursor int64, output io.Writer) error {
	conn, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	reader := json.NewDecoder(conn)
	encoder := json.NewEncoder(output)
	for {
		conn.SetReadDeadline(time.Now().Add(4 * liveInterval))
		var at int64
		if err = reader.Decode(&at); err != nil || at <= 0 {
			return errors.New("live feed unavailable")
		}
		update, err := usage(db, cursor)
		if err != nil || update.More {
			return errors.New("regular sync required")
		}
		if err = encoder.Encode(struct {
			page
			Sampled int64 `json:"sampled"`
		}{update, at}); err != nil {
			return err
		}
		cursor = update.Next
	}
}
