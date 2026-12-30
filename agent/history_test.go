package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestRestartsAndRetention(t *testing.T) {
	db, err := openStore(t.TempDir()+"/test.db", false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	for index, step := range []struct {
		generation string
		bytes      counter
		total      counter
		gap        bool
	}{
		{"first", counter{10, 10}, counter{}, false},
		{"first", counter{30, 40}, counter{20, 30}, false},
		{"first", counter{30, 40}, counter{20, 30}, false},
		{"second", counter{50, 60}, counter{70, 90}, true},
		{"second", counter{2, 65}, counter{70, 95}, true},
		{"second", counter{4, 67}, counter{72, 97}, true},
	} {
		if err := record(db, "xray", step.generation, start+int64(index)*8, map[string]counter{"test": step.bytes}, 0); err != nil {
			t.Fatal(err)
		}
		page, err := usage(db, 0)
		if err != nil || len(page.Items) != 1 {
			t.Fatal(page, err)
		}
		item := page.Items[0]
		if item.Up != step.total.Up || item.Down != step.total.Down || item.Gap != step.gap {
			t.Fatal(index, item)
		}
		if next, err := usage(db, page.Next); err != nil || len(next.Items) != 0 {
			t.Fatal(next, err)
		}
	}
	for _, days := range []int64{31, 370} {
		if err := record(db, "xray", "second", start+days*86400, map[string]counter{}, 0); err != nil {
			t.Fatal(err)
		}
		result, err := usage(db, 0)
		if err != nil {
			t.Fatal(err)
		}
		if days == 31 && (len(result.Items) != 1 || result.Items[0].Span != 86400 || result.Items[0].Down != 97) {
			t.Fatal(result)
		}
		if days == 370 && len(result.Items) != 0 {
			t.Fatal(result)
		}
	}
}

func TestSources(t *testing.T) {
	fixture := []*stat{{"user>>>test>>>traffic>>>downlink", 32768}, {"user>>>test>>>traffic>>>uplink", 8192}, {"inbound>>>test>>>traffic>>>uplink", 10}}
	ids := map[string]string{"test": "id"}
	expected := counter{8192, 32768}
	if parseStats(fixture, ids)["id"] != expected {
		t.Fatal("directions")
	}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		if req.Method != "GET" || req.Header.Get("Authorization") != "fixture-only" || req.URL.RawQuery != "" {
			t.Error("unsafe request")
		}
		switch req.URL.Path {
		case "/traffic":
			fmt.Fprint(writer, `{"test":{"tx":8192,"rx":32768}}`)
		case "/online":
			fmt.Fprint(writer, `{"test":2}`)
		default:
			t.Error("unexpected route")
		}
	}))
	defer server.Close()
	values, online, err := readHysteria(t.Context(), server.URL, config{Secret: "fixture-only", Hysteria: ids})
	if err != nil || values["id"] != expected || online != 2 {
		t.Fatal(err)
	}
}
func TestForced(t *testing.T) {
	for _, command := range []string{"collect", "status; sh", "usage --since -1", "client add extra"} {
		t.Setenv("SSH_ORIGINAL_COMMAND", command)
		if _, err := run([]string{"forced"}); err == nil {
			t.Fatal("accepted", command)
		}
	}
	for _, verb := range []string{"add", "remove", "list"} {
		result, err := run([]string{"client", verb})
		if err != nil || result.(map[string]any)["error"] != "not_implemented" {
			t.Fatal(verb)
		}
	}
}

func TestPagingAndLostSamples(t *testing.T) {
	db, err := openStore(t.TempDir()+"/test.db", false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	values := map[string]counter{}
	for index := 0; index < 2001; index++ {
		values[fmt.Sprint(index)] = counter{10, 20}
	}
	if err = record(db, "xray", "generation", 1800000000, values, 0); err != nil {
		t.Fatal(err)
	}
	first, err := usage(db, 0)
	if err != nil || len(first.Items) != 2000 || !first.More {
		t.Fatal("first page", err)
	}
	last, err := usage(db, first.Next)
	if err != nil || len(last.Items) != 1 || last.More {
		t.Fatal("last page", err)
	}
	if err = record(db, "xray", "generation", 1800000090, map[string]counter{"0": {32, 68}}, 0); err != nil {
		t.Fatal(err)
	}
	result, err := usage(db, last.Next)
	if err != nil || len(result.Items) != 1 || !result.Items[0].Gap || result.Items[0].Up != 22 || result.Items[0].Down != 48 {
		t.Fatal(result, err)
	}
}

func TestMinuteSampling(t *testing.T) {
	if collectionInterval != time.Minute {
		t.Fatal(collectionInterval)
	}
	db, err := openStore(t.TempDir()+"/test.db", false)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	const start = 1800000000
	for _, seconds := range []int64{0, 60, 123, 243} {
		if err := record(db, "xray", "generation", start+seconds, map[string]counter{"id": {2 * seconds, seconds}}, 0); err != nil {
			t.Fatal(err)
		}
		var rate *int64
		var gap bool
		if err := db.QueryRow("SELECT rate FROM health").Scan(&rate); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow("SELECT gap FROM usage ORDER BY rev DESC LIMIT 1").Scan(&gap); err != nil {
			t.Fatal(err)
		}
		if gap != (seconds == 243) {
			t.Fatal(seconds, gap)
		}
		if seconds == 0 || gap {
			if rate != nil {
				t.Fatal("rate without a reliable interval")
			}
		} else if rate == nil || *rate != 3 {
			t.Fatal("missing or incorrect per-second rate")
		}
	}
}
