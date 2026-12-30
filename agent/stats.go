package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Minimal protobuf v1 messages accepted by grpc-go's proto adapter.
// Wire fields follow xray.app.stats.command; reset (field 2) is always omitted.
type statsRequest struct {
	Pattern string `protobuf:"bytes,1,opt,name=pattern,proto3"`
}
type stat struct {
	Name  string `protobuf:"bytes,1,opt,name=name,proto3"`
	Value int64  `protobuf:"varint,2,opt,name=value,proto3"`
}
type statsReply struct {
	Stats []*stat `protobuf:"bytes,1,rep,name=stat,proto3"`
}

func (*statsRequest) ProtoMessage()  {}
func (message *statsRequest) Reset() { *message = statsRequest{} }
func (*statsRequest) String() string { return "QueryStatsRequest" }
func (*stat) ProtoMessage()          {}
func (message *stat) Reset()         { *message = stat{} }
func (*stat) String() string         { return "Stat" }
func (*statsReply) ProtoMessage()    {}
func (message *statsReply) Reset()   { *message = statsReply{} }
func (*statsReply) String() string   { return "QueryStatsResponse" }

type config struct {
	Secret   string
	Xray     map[string]string
	Hysteria map[string]string
	Unit     string
}

func parseStats(entries []*stat, ids map[string]string) map[string]counter {
	values := map[string]counter{}
	for _, entry := range entries {
		parts := strings.Split(entry.Name, ">>>")
		if len(parts) != 4 || parts[0] != "user" || parts[2] != "traffic" {
			continue
		}
		id, ok := ids[parts[1]]
		if !ok {
			continue
		}
		value := values[id]
		switch parts[3] {
		case "uplink":
			value.Up = entry.Value
		case "downlink":
			value.Down = entry.Value
		default:
			continue
		}
		values[id] = value
	}
	return values
}

func readXray(ctx context.Context, ids map[string]string) (map[string]counter, error) {
	connection, err := grpc.NewClient("unix:///run/portwatch-xray/stats.sock", grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	var reply statsReply
	err = connection.Invoke(ctx, "/xray.app.stats.command.StatsService/QueryStats", &statsRequest{"user>>>"}, &reply)
	return parseStats(reply.Stats, ids), err
}

func readHysteria(ctx context.Context, base string, cfg config) (map[string]counter, int, error) {
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(path string, destination any) error {
		req, err := http.NewRequestWithContext(ctx, "GET", base+path, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", cfg.Secret)
		response, err := client.Do(req)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		if response.StatusCode != 200 {
			return errors.New("stats unavailable")
		}
		return json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(destination)
	}
	traffic := map[string]counter{}
	online := map[string]int{}
	if err := get("/traffic", &traffic); err != nil {
		return nil, 0, err
	}
	if err := get("/online", &online); err != nil {
		return nil, 0, err
	}
	values := map[string]counter{}
	count := 0
	for name, id := range cfg.Hysteria {
		if value, ok := traffic[name]; ok {
			values[id] = value
		}
		count += online[name]
	}
	return values, count, nil
}

func property(unit, key string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "/usr/bin/systemctl", "show", unit, "-p", key, "--value").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(output))
}

func collect(db *sql.DB, cfg config, kind string) error {
	unit, ids := "xray.service", cfg.Xray
	if kind == "hysteria" {
		unit, ids = cfg.Unit, cfg.Hysteria
	}
	for attempt := 0; attempt < 2; attempt++ {
		invocation := property(unit, "InvocationID")
		if invocation == "" {
			break
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		var values map[string]counter
		var online int
		var err error
		if kind == "xray" {
			values, err = readXray(ctx, ids)
		} else {
			values, online, err = readHysteria(ctx, "http://127.0.0.1:19091", cfg)
		}
		cancel()
		if invocation != property(unit, "InvocationID") {
			continue
		}
		if err != nil {
			return err
		}
		// A missing user after restart may not have sent a single byte yet.
		// Keep zeros current, but never lower a previously observed positive counter.
		for _, id := range ids {
			if _, found := values[id]; found {
				continue
			}
			var previous string
			var old counter
			err = db.QueryRow("SELECT invocation,up,down FROM baseline WHERE id=?", id).Scan(&previous, &old.Up, &old.Down)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if previous != invocation || old == (counter{}) {
				values[id] = counter{}
			}
		}
		return record(db, kind, invocation, time.Now().Unix(), values, online)
	}
	return fmt.Errorf("%s unavailable", kind)
}
