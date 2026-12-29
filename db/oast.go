package db

import (
	"database/sql"
	"errors"
	"time"
)

// OAST（Out-of-band Application Security Testing）带外回调检测的持久化。
//
// 移植自 failsafe-artex/oast（HTTP-only 阶段）：token 按任务铸造并注入 payload，
// 任何携带已知 token 的回调都会追加到 oast_interactions；token 与 interaction
// 运行时永不更新/删除，证据链 append-only，留存由操作员负责。
//
// 表结构与 db/schema.sql 的 OAST 段保持一致（两处同步维护）；EnsureOASTTables
// 在监听器启动时执行同一份 DDL，功能自包含、幂等，不依赖 schema 已应用。

const oastSchema = `
CREATE TABLE IF NOT EXISTS oast_tokens (
    token       TEXT PRIMARY KEY,
    task_id     BIGINT NOT NULL DEFAULT 0,
    label       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oast_tokens_task ON oast_tokens(task_id);

CREATE TABLE IF NOT EXISTS oast_interactions (
    id          BIGSERIAL PRIMARY KEY,
    token       TEXT NOT NULL,
    task_id     BIGINT NOT NULL DEFAULT 0,
    proto       TEXT NOT NULL DEFAULT 'http',
    method      TEXT NOT NULL DEFAULT '',
    host        TEXT NOT NULL DEFAULT '',
    path        TEXT NOT NULL DEFAULT '',
    peer        TEXT NOT NULL DEFAULT '',
    user_agent  TEXT NOT NULL DEFAULT '',
    body        TEXT NOT NULL DEFAULT '',
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finding_id  BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_oast_interactions_token ON oast_interactions(token, id);
CREATE INDEX IF NOT EXISTS idx_oast_interactions_task ON oast_interactions(task_id, id);
`

// OASTToken 是一枚已铸造的回调 token。
type OASTToken struct {
	Token     string    `json:"token"`
	TaskID    int64     `json:"task_id"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// OASTInteraction 是监听器收到的一次带外回调。Body 以文本存储，可能是截断预览
// （写入前已在 port_oast 层截断到上限）。FindingID 是命中后自动生成的发现草稿 id
// （0 = 未联动）。
type OASTInteraction struct {
	ID        int64     `json:"id"`
	Token     string    `json:"token"`
	TaskID    int64     `json:"task_id"`
	Proto     string    `json:"proto"`
	Method    string    `json:"method"`
	Host      string    `json:"host"`
	Path      string    `json:"path"`
	Peer      string    `json:"peer"`
	UserAgent string    `json:"user_agent"`
	Body      string    `json:"body"`
	Received  time.Time `json:"received_at"`
	FindingID int64     `json:"finding_id,omitempty"`
}

// EnsureOASTTables 创建 OAST 表（不存在时）。OAST 默认关闭，本方法只在操作员
// 开启监听器时由 port_oast.Open 调用。
func (d *DB) EnsureOASTTables() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(oastSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// InsertOASTToken 记录一枚刚铸造的 token。token 随机且为主键，碰撞会使插入失败
// 而不是覆盖他人 token（调用方以重试兜底）。
func (d *DB) InsertOASTToken(token string, taskID int64, label string, expiresAt time.Time) error {
	_, err := d.Exec(`
INSERT INTO oast_tokens(token, task_id, label, expires_at)
VALUES($1,$2,$3,$4)`, token, taskID, label, expiresAt)
	return err
}

// LookupOASTToken 返回 token 行；token 未知时 ok=false。过期与否由调用方决定
// （过期 token 的行保留作审计轨迹）。
func (d *DB) LookupOASTToken(token string) (OASTToken, bool, error) {
	var t OASTToken
	err := d.QueryRow(`
SELECT token, task_id, label, created_at, expires_at
FROM oast_tokens WHERE token=$1`, token).
		Scan(&t.Token, &t.TaskID, &t.Label, &t.CreatedAt, &t.ExpiresAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return OASTToken{}, false, nil
		}
		return OASTToken{}, false, err
	}
	return t, true, nil
}

// InsertOASTInteraction 追加一次回调并返回其 id。received_at 走列默认 now()。
func (d *DB) InsertOASTInteraction(in OASTInteraction) (int64, error) {
	var id int64
	err := d.QueryRow(`
INSERT INTO oast_interactions(token, task_id, proto, method, host, path, peer, user_agent, body)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
RETURNING id`,
		utf8Clean(in.Token), in.TaskID, utf8Clean(in.Proto), utf8Clean(in.Method),
		utf8Clean(in.Host), utf8Clean(in.Path), utf8Clean(in.Peer), utf8Clean(in.UserAgent), utf8Clean(in.Body)).Scan(&id)
	return id, err
}

// ListOASTInteractions 返回某 token 的回调，按 id 升序、严格大于 afterID。
func (d *DB) ListOASTInteractions(token string, afterID int64, limit int) ([]OASTInteraction, error) {
	limit = resolveQueryLimit(limit, 20, 0)
	rows, err := d.Query(`
SELECT id, token, task_id, proto, method, host, path, peer, user_agent, body, received_at, finding_id
FROM oast_interactions
WHERE token=$1 AND id>$2
ORDER BY id
LIMIT $3`, token, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []OASTInteraction{}
	for rows.Next() {
		var in OASTInteraction
		if err := rows.Scan(&in.ID, &in.Token, &in.TaskID, &in.Proto, &in.Method, &in.Host,
			&in.Path, &in.Peer, &in.UserAgent, &in.Body, &in.Received, &in.FindingID); err != nil {
			return nil, err
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

// MarkOASTInteractionFinding 把一次回调挂到其命中的发现草稿（回调→finding 联动）。
func (d *DB) MarkOASTInteractionFinding(id, findingID int64) error {
	_, err := d.Exec(`UPDATE oast_interactions SET finding_id=$2 WHERE id=$1`, id, findingID)
	return err
}

// OASTFirstFindingID 返回某 token 已联动的发现草稿 id（同一 token 只建一条草稿，
// 后续回调挂到同一条）；尚无联动时返回 0。
func (d *DB) OASTFirstFindingID(token string) (int64, error) {
	var id int64
	err := d.QueryRow(`
SELECT finding_id FROM oast_interactions
WHERE token=$1 AND finding_id>0
ORDER BY id LIMIT 1`, token).Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}
	return id, nil
}
