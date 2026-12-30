package main

import (
	"database/sql"
	"errors"
	"time"

	"github.com/google/uuid"
	_ "modernc.org/sqlite"
)

type counter struct {
	Up   int64 `json:"tx"`
	Down int64 `json:"rx"`
}

type interval struct {
	ID     string `json:"id"`
	Start  int64  `json:"start"`
	Span   int    `json:"span"`
	Up     int64  `json:"up"`
	Down   int64  `json:"down"`
	Gap    bool   `json:"gap"`
	Active int64  `json:"active"`
}

type page struct {
	Schema  int        `json:"schema"`
	History string     `json:"history"`
	Next    int64      `json:"next"`
	More    bool       `json:"more"`
	Items   []interval `json:"items"`
}

func openStore(path string, readOnly bool) (*sql.DB, error) {
	mode := "rwc"
	if readOnly {
		mode = "ro"
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode="+mode+"&_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if !readOnly {
		_, err = db.Exec(`
 CREATE TABLE IF NOT EXISTS history(id TEXT PRIMARY KEY, compacted INTEGER);
 CREATE TABLE IF NOT EXISTS baseline(id TEXT PRIMARY KEY, invocation TEXT, at INTEGER, up INTEGER, down INTEGER);
 CREATE TABLE IF NOT EXISTS usage(rev INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT, start INTEGER, span INTEGER, up INTEGER, down INTEGER, gap INTEGER, active INTEGER, UNIQUE(id,start,span));
 CREATE INDEX IF NOT EXISTS age ON usage(span,start);
 CREATE TABLE IF NOT EXISTS health(kind TEXT PRIMARY KEY, at INTEGER, rate INTEGER, online INTEGER);
 INSERT INTO history SELECT ?,0 WHERE NOT EXISTS(SELECT 1 FROM history)`, uuid.NewString())
		if err != nil {
			db.Close()
			return nil, err
		}
	}
	return db, nil
}

// A new process starts at zero. A reset inside one invocation has no known start time.
func delta(old, current counter, restart bool) (counter, bool) {
	if restart {
		return current, true
	}
	diff := counter{current.Up - old.Up, current.Down - old.Down}
	return counter{max(diff.Up, 0), max(diff.Down, 0)}, diff.Up < 0 || diff.Down < 0
}

func record(db *sql.DB, kind, invocation string, at int64, values map[string]counter, online int) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var rate int64
	reliable := true
	for id, current := range values {
		if current.Up < 0 || current.Down < 0 {
			return errors.New("negative counter")
		}
		var old counter
		var previous string
		var last int64
		err = tx.QueryRow("SELECT invocation,at,up,down FROM baseline WHERE id=?", id).Scan(&previous, &last, &old.Up, &old.Down)
		var diff counter
		var gap bool
		switch {
		case errors.Is(err, sql.ErrNoRows):
			reliable = false
		case err != nil:
			return err
		default:
			diff, gap = delta(old, current, previous != invocation)
			gap = gap || at-last >= sampleTimeout || at <= last
			if gap {
				reliable = false
			} else {
				rate += (diff.Up + diff.Down) / (at - last)
			}
		}
		if _, err = tx.Exec("INSERT OR REPLACE INTO baseline VALUES(?,?,?,?,?)", id, invocation, at, current.Up, current.Down); err != nil {
			return err
		}
		var active int64
		if diff.Up+diff.Down > 0 {
			active = at
		}
		// Every revision replaces a complete minute. Replaying a page is idempotent.
		_, err = tx.Exec(`INSERT OR REPLACE INTO usage(id,start,span,up,down,gap,active)
 SELECT ?,?,60,?+ifnull(up,0),?+ifnull(down,0),max(?,ifnull(gap,0)),max(?,ifnull(active,0))
 FROM (SELECT 1) LEFT JOIN usage ON id=? AND start=? AND span=60`, id, at/60*60, diff.Up, diff.Down, gap, active, id, at/60*60)
		if err != nil {
			return err
		}
	}
	var speed any
	if reliable {
		speed = rate
	}
	if _, err = tx.Exec("INSERT OR REPLACE INTO health VALUES(?,?,?,?)", kind, at, speed, online); err != nil {
		return err
	}
	if err = compact(tx, at); err != nil {
		return err
	}
	return tx.Commit()
}

func compact(tx *sql.Tx, at int64) error {
	day := at / 86400 * 86400
	var previous int64
	if err := tx.QueryRow("SELECT compacted FROM history").Scan(&previous); err != nil {
		return err
	}
	if previous >= day {
		return nil
	}
	cutoff := day - 30*86400
	_, err := tx.Exec(`INSERT OR REPLACE INTO usage(id,start,span,up,down,gap,active)
 SELECT id,start/86400*86400,86400,sum(up),sum(down),max(gap),max(active) FROM usage
 WHERE span=60 AND start<? GROUP BY id,start/86400`, cutoff)
	if err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM usage WHERE (span=60 AND start<?) OR start<?", cutoff, time.Unix(day, 0).UTC().AddDate(-1, 0, 0).Unix()); err != nil {
		return err
	}
	if _, err = tx.Exec("DELETE FROM baseline WHERE at<?", time.Unix(day, 0).UTC().AddDate(-1, 0, 0).Unix()); err != nil {
		return err
	}
	_, err = tx.Exec("UPDATE history SET compacted=?", day)
	return err
}

func usage(db *sql.DB, cursor int64) (page, error) {
	result := page{Schema: 1, Next: cursor, Items: []interval{}}
	tx, err := db.Begin()
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	if err = tx.QueryRow("SELECT id FROM history").Scan(&result.History); err != nil {
		return result, err
	}
	rows, err := tx.Query("SELECT rev,id,start,span,up,down,gap,active FROM usage WHERE rev>? ORDER BY rev LIMIT 2001", cursor)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		if len(result.Items) == 2000 {
			result.More = true
			break
		}
		var item interval
		if err = rows.Scan(&result.Next, &item.ID, &item.Start, &item.Span, &item.Up, &item.Down, &item.Gap, &item.Active); err != nil {
			return result, err
		}
		result.Items = append(result.Items, item)
	}
	return result, rows.Err()
}
