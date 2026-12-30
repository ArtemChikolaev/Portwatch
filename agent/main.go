package main

import (
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

var version = "development"

const (
	database           = "/var/lib/portwatch/usage.db"
	collectionInterval = time.Minute
	// Allow jitter in the two sequential probes, but flag a missed minute.
	sampleTimeout = int64((collectionInterval + collectionInterval/2) / time.Second)
)

func listening(protocol string) bool {
	state := "0A"
	if protocol == "udp" {
		state = "07"
	}
	for _, suffix := range []string{"", "6"} {
		content, _ := os.ReadFile("/proc/net/" + protocol + suffix)
		for _, line := range strings.Split(string(content), "\n") {
			fields := strings.Fields(line)
			if len(fields) > 3 && strings.HasSuffix(fields[1], ":01BB") && fields[3] == state {
				return true
			}
		}
	}
	return false
}

func status(db *sql.DB) map[string]any {
	result := map[string]any{"schema": 1, "version": version, "xray": property("xray.service", "ActiveState"), "tcp": listening("tcp"), "udp": listening("udp")}
	if file, err := os.Stat(livePath); err == nil && file.Mode()&os.ModeSocket != 0 {
		result["live"] = true
	}
	unit, _ := os.ReadFile("/etc/portwatch/unit")
	if name := strings.TrimSpace(string(unit)); name != "" {
		result["hysteria"] = property(name, "ActiveState")
	} else {
		result["hysteria"] = ""
	}
	// Observe leaf expiry only; the Mac independently verifies the public chain and hostname.
	connection, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", "127.0.0.1:443", &tls.Config{InsecureSkipVerify: true})
	if err == nil {
		defer connection.Close()
		if certs := connection.ConnectionState().PeerCertificates; len(certs) > 0 {
			result["expiry"] = certs[0].NotAfter.Unix()
		}
	}
	if data, err := os.ReadFile("/proc/uptime"); err == nil {
		seconds, _ := strconv.ParseFloat(strings.Fields(string(data))[0], 64)
		result["uptime"] = int64(seconds)
	}
	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			var amount int64
			if _, err := fmt.Sscanf(line, "MemAvailable: %d", &amount); err == nil {
				result["ramFree"] = amount * 1024
			}
		}
	}
	var disk syscall.Statfs_t
	if syscall.Statfs("/var/lib/portwatch", &disk) == nil {
		result["diskFree"] = int64(disk.Bavail) * int64(disk.Bsize)
	}
	var at, rate, active, online sql.NullInt64
	if db.QueryRow("SELECT min(at),CASE WHEN count(rate)=2 THEN sum(rate) END,sum(online) FROM health HAVING count(*)=2").Scan(&at, &rate, &online) == nil && at.Valid {
		result["collected"] = at.Int64
		result["online"] = online.Int64
		if rate.Valid && time.Now().Unix()-at.Int64 < sampleTimeout {
			result["rate"] = rate.Int64
		}
	}
	if db.QueryRow("SELECT max(active) FROM usage").Scan(&active) == nil && active.Valid && active.Int64 > 0 {
		result["lastActive"] = active.Int64
	}
	if _, revision, err := profileData(); err == nil {
		result["profileRevision"] = revision
	}
	return result
}

func run(args []string) (any, error) {
	if len(args) == 1 && args[0] == "forced" {
		args = strings.Fields(os.Getenv("SSH_ORIGINAL_COMMAND"))
		if len(args) == 0 || args[0] == "collect" {
			return nil, errors.New("denied")
		}
	}
	if len(args) == 2 && args[0] == "client" && (args[1] == "add" || args[1] == "remove" || args[1] == "list") {
		return map[string]any{"schema": 1, "error": "not_implemented"}, nil
	}
	if len(args) == 1 && args[0] == "collect" {
		data, err := os.ReadFile("/etc/portwatch/collector.json")
		var cfg config
		if err != nil || json.Unmarshal(data, &cfg) != nil || cfg.Secret == "" {
			return nil, errors.New("configuration unavailable")
		}
		db, err := openStore(database, false)
		if err != nil {
			return nil, err
		}
		defer db.Close()
		sample := func() bool {
			ok := true
			current := withMapping(cfg, syncRoot)
			for _, kind := range []string{"xray", "hysteria"} {
				if collect(db, current, kind) != nil {
					ok = false
					fmt.Fprintln(os.Stderr, kind, "collection failed")
				}
			}
			return ok
		}
		feed, err := startFeed(livePath)
		if err == nil {
			defer feed.listener.Close()
			feed.loop(sample)
			return nil, errors.New("live listener stopped")
		}
		// Keep collecting even if the optional socket cannot be created.
		fmt.Fprintln(os.Stderr, "live feed unavailable")
		ticker := time.NewTicker(collectionInterval)
		defer ticker.Stop()
		for {
			sample()
			<-ticker.C
		}
	}
	if len(args) == 1 && args[0] == "profiles" {
		data, _, err := profileData()
		if err != nil {
			return nil, err
		}
		return data, nil
	}
	db, err := openStore(database, true)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if len(args) == 1 && args[0] == "status" {
		return status(db), nil
	}
	if len(args) == 3 && (args[0] == "usage" || args[0] == "watch") && args[1] == "--since" {
		cursor, err := strconv.ParseInt(args[2], 10, 64)
		if err == nil && cursor >= 0 {
			if args[0] == "watch" {
				return nil, watch(db, livePath, cursor, os.Stdout)
			}
			return usage(db, cursor)
		}
	}
	return nil, errors.New("unsupported command")
}

func main() {
	result, err := run(os.Args[1:])
	if err != nil {
		fmt.Println(`{"schema":1,"error":"unavailable"}`)
		os.Exit(1)
	}
	if json.NewEncoder(os.Stdout).Encode(result) != nil {
		os.Exit(1)
	}
}
