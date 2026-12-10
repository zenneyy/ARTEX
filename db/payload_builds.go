package db

import (
	"encoding/json"
	"time"
)

// PayloadBuild records one Payload Lab build. The generated file lives under
// <data>/payloads/; Path is relative to the data dir.
type PayloadBuild struct {
	ID        int64           `json:"id"`
	TaskID    int64           `json:"task_id"`
	Template  string          `json:"template"`
	Language  string          `json:"language"`
	Encoders  json.RawMessage `json:"encoders"`
	Params    json.RawMessage `json:"params"`
	SHA256    string          `json:"sha256"`
	Size      int             `json:"size"`
	Path      string          `json:"path"`
	CreatedBy string          `json:"created_by"`
	CreatedAt time.Time       `json:"created_at"`
}

func (d *DB) CreatePayloadBuild(b *PayloadBuild) error {
	if len(b.Encoders) == 0 {
		b.Encoders = []byte("[]")
	}
	if len(b.Params) == 0 {
		b.Params = []byte("{}")
	}
	return d.QueryRow(`INSERT INTO payload_builds(task_id,template,language,encoders,params,sha256,size,path,created_by)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id, created_at`,
		b.TaskID, b.Template, b.Language, b.Encoders, b.Params, b.SHA256, b.Size, b.Path, b.CreatedBy).
		Scan(&b.ID, &b.CreatedAt)
}

func (d *DB) ListPayloadBuilds(taskID int64, limit int) ([]PayloadBuild, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT id,task_id,template,language,encoders,params,sha256,size,path,created_by,created_at
FROM payload_builds WHERE ($1=0 OR task_id=$1) ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []PayloadBuild{}
	for rows.Next() {
		var b PayloadBuild
		if err := rows.Scan(&b.ID, &b.TaskID, &b.Template, &b.Language, &b.Encoders, &b.Params,
			&b.SHA256, &b.Size, &b.Path, &b.CreatedBy, &b.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func (d *DB) GetPayloadBuild(id int64) (*PayloadBuild, error) {
	var b PayloadBuild
	err := d.QueryRow(`SELECT id,task_id,template,language,encoders,params,sha256,size,path,created_by,created_at
FROM payload_builds WHERE id=$1`, id).Scan(&b.ID, &b.TaskID, &b.Template, &b.Language, &b.Encoders,
		&b.Params, &b.SHA256, &b.Size, &b.Path, &b.CreatedBy, &b.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &b, nil
}
