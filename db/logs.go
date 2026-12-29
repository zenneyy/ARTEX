package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// DBLog is one persisted backend log row from the server_logs table.
type DBLog struct {
	ID        int64
	CreatedAt time.Time
	Level     string
	Tag       string
	Text      string
}

// InsertLog appends one log line and returns its auto-assigned id.
func (d *DB) InsertLog(level, tag, text string) (int64, error) {
	var id int64
	err := d.QueryRowContext(context.Background(),
		"INSERT INTO server_logs(level,tag,text) VALUES($1,$2,$3) RETURNING id",
		utf8Clean(level), utf8Clean(tag), utf8Clean(text),
	).Scan(&id)
	return id, err
}

// RecentLogs returns the most recent limit rows, oldest-first.
func (d *DB) RecentLogs(limit int) ([]*DBLog, error) {
	limit = resolveQueryLimit(limit, 200, 5000)
	rows, err := d.QueryContext(context.Background(),
		`SELECT id, created_at, level, tag, text
		   FROM server_logs
		  ORDER BY id DESC
		  LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DBLog
	for rows.Next() {
		l := &DBLog{}
		if err := rows.Scan(&l.ID, &l.CreatedAt, &l.Level, &l.Tag, &l.Text); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Reverse to oldest-first
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// ListLogsBefore returns up to limit rows with id < beforeID, oldest-first.
func (d *DB) ListLogsBefore(beforeID int64, limit int) ([]*DBLog, error) {
	limit = resolveQueryLimit(limit, 200, 5000)
	rows, err := d.QueryContext(context.Background(),
		`SELECT id, created_at, level, tag, text
		   FROM server_logs
		  WHERE id < $1
		  ORDER BY id DESC
		  LIMIT $2`, beforeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DBLog
	for rows.Next() {
		l := &DBLog{}
		if err := rows.Scan(&l.ID, &l.CreatedAt, &l.Level, &l.Tag, &l.Text); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Reverse to oldest-first
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// LogLevelCount is one level/tag row count inside a time window.
type LogLevelCount struct {
	Level string
	Tag   string
	Count int64
}

// LogCluster is a normalized error cluster for diagnostic bundles.
type LogCluster struct {
	Level    string
	Tag      string
	Text     string
	Count    int64
	FirstAt  time.Time
	LastAt   time.Time
	SampleID int64
}

// LogLevelCounts returns row counts grouped by level and tag since the given time.
func (d *DB) LogLevelCounts(since time.Time) ([]LogLevelCount, error) {
	rows, err := d.QueryContext(context.Background(),
		`SELECT level, tag, count(*) FROM server_logs
		  WHERE created_at >= $1 GROUP BY 1,2 ORDER BY 3 DESC LIMIT 200`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LogLevelCount
	for rows.Next() {
		var c LogLevelCount
		if err := rows.Scan(&c.Level, &c.Tag, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// LogErrorClusters aggregates error logs by their first 4KB since the given time.
func (d *DB) LogErrorClusters(since time.Time, limit int) ([]LogCluster, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := d.QueryContext(context.Background(),
		`SELECT min(id), level, tag, left(text,4000) AS t, count(*), min(created_at), max(created_at)
		   FROM server_logs
		  WHERE created_at >= $1 AND level='error'
		  GROUP BY level, tag, t
		  ORDER BY count(*) DESC, max(created_at) DESC
		  LIMIT $2`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LogCluster
	for rows.Next() {
		var c LogCluster
		if err := rows.Scan(&c.SampleID, &c.Level, &c.Tag, &c.Text, &c.Count, &c.FirstAt, &c.LastAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// LogSampleByLevel returns sampled warn/info logs per tag since the given time.
func (d *DB) LogSampleByLevel(since time.Time, level string, perTag int) ([]*DBLog, error) {
	if perTag <= 0 {
		perTag = 20
	}
	if level != "warn" && level != "info" {
		return nil, nil
	}
	rows, err := d.QueryContext(context.Background(),
		`SELECT id, created_at, level, tag, text FROM (
		   SELECT id, created_at, level, tag, text,
		          row_number() OVER (PARTITION BY tag ORDER BY id DESC) AS rn
		     FROM server_logs WHERE created_at >= $1 AND level=$2
		 ) x WHERE rn <= $3 ORDER BY id`, since, level, perTag)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*DBLog
	for rows.Next() {
		l := &DBLog{}
		if err := rows.Scan(&l.ID, &l.CreatedAt, &l.Level, &l.Tag, &l.Text); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// PruneLogs trims old or excessive server_logs rows.
func (d *DB) PruneLogs(retain time.Duration, maxRows int64) error {
	ctx := context.Background()
	if retain > 0 {
		if _, err := d.ExecContext(ctx,
			`DELETE FROM server_logs WHERE created_at < now() - $1::interval`,
			fmt.Sprintf("%d hours", int(retain.Hours()))); err != nil {
			return err
		}
	}
	if maxRows > 0 {
		var cutoff int64
		err := d.QueryRowContext(ctx,
			`SELECT id FROM server_logs ORDER BY id DESC OFFSET $1 LIMIT 1`, maxRows).Scan(&cutoff)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return err
		}
		if _, err := d.ExecContext(ctx, `DELETE FROM server_logs WHERE id <= $1`, cutoff); err != nil {
			return err
		}
	}
	return nil
}
