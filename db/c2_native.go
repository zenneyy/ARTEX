package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// 原生 C2（公开版）。这些方法只做持久化；监听器生命周期在 c2/native 包，
// HTTP 鉴权在 c2/protocol。表结构见 schema.sql。
//
// 与内部版的差异（公开版安全边界）：植入体注册落 pending 状态，由管理员
// 审批（ApproveC2Session / RejectC2Session）后才 online；拒绝是终态。

type C2Listener struct {
	ID        int64           `json:"id"`
	TaskID    int64           `json:"task_id"`
	Name      string          `json:"name"`
	Kind      string          `json:"kind"`
	BindHost  string          `json:"bind_host"`
	Port      int             `json:"port"`
	PathToken string          `json:"path_token,omitempty"` // 只在创建时返回给前端/Agent
	BaseURL   string          `json:"base_url"`
	Status    string          `json:"status"`
	Config    json.RawMessage `json:"config,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

type C2Payload struct {
	ID         int64      `json:"id"`
	ListenerID int64      `json:"listener_id"`
	TokenHash  string     `json:"-"`
	SecretRef  int64      `json:"-"`
	OS         string     `json:"os"`
	Format     string     `json:"format"`
	CreatedBy  string     `json:"created_by"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

type C2Session struct {
	ID         int64           `json:"id"`
	ListenerID int64           `json:"listener_id"`
	SessionID  string          `json:"session_id"`
	Host       string          `json:"host"`
	Username   string          `json:"username"`
	OS         string          `json:"os"`
	Arch       string          `json:"arch"`
	PID        int             `json:"pid"`
	RemoteAddr string          `json:"remote_addr"`
	Status     string          `json:"status"` // pending/online/offline/rejected
	FirstSeen  time.Time       `json:"first_seen"`
	LastSeen   time.Time       `json:"last_seen"`
	Meta       json.RawMessage `json:"meta,omitempty"`
}

type C2Task struct {
	ID              int64      `json:"id"`
	SessionID       int64      `json:"session_id"`
	Command         string     `json:"command"`
	Status          string     `json:"status"`
	ApprovalStatus  string     `json:"approval_status"`
	Output          string     `json:"output,omitempty"`
	OutputTruncated bool       `json:"output_truncated,omitempty"`
	Error           string     `json:"error,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	StartedAt       *time.Time `json:"started_at,omitempty"`
	FinishedAt      *time.Time `json:"finished_at,omitempty"`
}

type C2Event struct {
	ID         int64     `json:"id"`
	ListenerID int64     `json:"listener_id,omitempty"`
	SessionID  int64     `json:"session_id,omitempty"`
	Level      string    `json:"level"`
	Category   string    `json:"category"`
	Message    string    `json:"message"`
	CreatedAt  time.Time `json:"created_at"`
}

func (d *DB) CreateC2Listener(l *C2Listener) error {
	cfg := l.Config
	if len(cfg) == 0 {
		cfg = []byte("{}")
	}
	return d.QueryRow(`INSERT INTO c2_listeners(task_id,name,kind,bind_host,port,path_token,base_url,status,config)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
RETURNING id, created_at, updated_at`, l.TaskID, l.Name, l.Kind, l.BindHost, l.Port,
		l.PathToken, l.BaseURL, l.Status, cfg).Scan(&l.ID, &l.CreatedAt, &l.UpdatedAt)
}

func (d *DB) UpdateC2Listener(l *C2Listener) error {
	cfg := l.Config
	if len(cfg) == 0 {
		cfg = []byte("{}")
	}
	_, err := d.Exec(`UPDATE c2_listeners SET name=$2, bind_host=$3, port=$4, base_url=$5,
status=$6, config=$7, updated_at=now(), stopped_at=CASE WHEN $6='stopped' THEN now() ELSE stopped_at END
WHERE id=$1`, l.ID, l.Name, l.BindHost, l.Port, l.BaseURL, l.Status, cfg)
	return err
}

func (d *DB) SetC2ListenerStatus(id int64, status string) error {
	_, err := d.Exec(`UPDATE c2_listeners SET status=$2, updated_at=now(),
stopped_at=CASE WHEN $2='stopped' THEN now() ELSE stopped_at END WHERE id=$1`, id, status)
	return err
}

func (d *DB) ListC2Listeners(taskID int64) ([]C2Listener, error) {
	var rows *sql.Rows
	var err error
	if taskID > 0 {
		rows, err = d.Query(`SELECT id,task_id,name,kind,bind_host,port,path_token,base_url,status,config,created_at,updated_at
FROM c2_listeners WHERE task_id=$1 ORDER BY id DESC`, taskID)
	} else {
		rows, err = d.Query(`SELECT id,task_id,name,kind,bind_host,port,path_token,base_url,status,config,created_at,updated_at
FROM c2_listeners ORDER BY id DESC LIMIT $1`, resolveQueryLimit(0, 200, 0))
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []C2Listener{}
	for rows.Next() {
		var l C2Listener
		if err := rows.Scan(&l.ID, &l.TaskID, &l.Name, &l.Kind, &l.BindHost, &l.Port, &l.PathToken,
			&l.BaseURL, &l.Status, &l.Config, &l.CreatedAt, &l.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (d *DB) GetC2Listener(id int64) (*C2Listener, error) {
	var l C2Listener
	err := d.QueryRow(`SELECT id,task_id,name,kind,bind_host,port,path_token,base_url,status,config,created_at,updated_at
FROM c2_listeners WHERE id=$1`, id).Scan(&l.ID, &l.TaskID, &l.Name, &l.Kind, &l.BindHost, &l.Port,
		&l.PathToken, &l.BaseURL, &l.Status, &l.Config, &l.CreatedAt, &l.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &l, nil
}

func (d *DB) DeleteC2Listener(id int64) error {
	_, err := d.Exec(`DELETE FROM c2_listeners WHERE id=$1`, id)
	return err
}

func (d *DB) CreateC2Payload(p *C2Payload) error {
	var exp any
	if p.ExpiresAt != nil {
		exp = *p.ExpiresAt
	}
	return d.QueryRow(`INSERT INTO c2_payloads(listener_id,token_hash,secret_ref,os,format,created_by,expires_at)
VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id, created_at`,
		p.ListenerID, p.TokenHash, p.SecretRef, p.OS, p.Format, p.CreatedBy, exp).Scan(&p.ID, &p.CreatedAt)
}

// C2PayloadByToken 找到未吊销、未过期的载荷，并带出监听器（task/path_token）。
func (d *DB) C2PayloadByToken(tokenHash string) (*C2Payload, *C2Listener, error) {
	var p C2Payload
	var l C2Listener
	err := d.QueryRow(`SELECT p.id,p.listener_id,p.token_hash,p.secret_ref,p.os,p.format,p.created_by,
p.expires_at,p.revoked_at,p.created_at,
l.id,l.task_id,l.name,l.kind,l.bind_host,l.port,l.path_token,l.base_url,l.status,l.config,l.created_at,l.updated_at
FROM c2_payloads p JOIN c2_listeners l ON l.id=p.listener_id
WHERE p.token_hash=$1 AND p.revoked_at IS NULL AND (p.expires_at IS NULL OR p.expires_at > now())`, tokenHash).
		Scan(&p.ID, &p.ListenerID, &p.TokenHash, &p.SecretRef, &p.OS, &p.Format, &p.CreatedBy,
			&p.ExpiresAt, &p.RevokedAt, &p.CreatedAt,
			&l.ID, &l.TaskID, &l.Name, &l.Kind, &l.BindHost, &l.Port, &l.PathToken, &l.BaseURL,
			&l.Status, &l.Config, &l.CreatedAt, &l.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return &p, &l, nil
}

func (d *DB) RevokeC2Payloads(listenerID int64) error {
	_, err := d.Exec(`UPDATE c2_payloads SET revoked_at=now() WHERE listener_id=$1 AND revoked_at IS NULL`, listenerID)
	return err
}

// UpsertC2Session 写入注册行。公开版注册是 pending（审批边界），status 随
// struct 传入而不是写死 online；冲突（同 session_id 重推）时也保持传入状态。
func (d *DB) UpsertC2Session(s *C2Session) error {
	meta := s.Meta
	if len(meta) == 0 {
		meta = []byte("{}")
	} else {
		meta = jsonbClean(meta)
	}
	return d.QueryRow(`INSERT INTO c2_sessions(listener_id,session_id,host,username,os,arch,pid,remote_addr,status,meta)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT (session_id) DO UPDATE SET host=EXCLUDED.host, username=EXCLUDED.username, os=EXCLUDED.os,
arch=EXCLUDED.arch, pid=EXCLUDED.pid, remote_addr=EXCLUDED.remote_addr, status=EXCLUDED.status,
last_seen=now(), meta=EXCLUDED.meta
RETURNING id, first_seen, last_seen`, s.ListenerID, utf8Clean(s.SessionID), utf8Clean(s.Host), utf8Clean(s.Username), utf8Clean(s.OS),
		utf8Clean(s.Arch), s.PID, utf8Clean(s.RemoteAddr), utf8Clean(s.Status), meta).Scan(&s.ID, &s.FirstSeen, &s.LastSeen)
}

func (d *DB) TouchC2Session(id int64, remote, status string) error {
	if status == "" {
		status = "online"
	}
	_, err := d.Exec(`UPDATE c2_sessions SET last_seen=now(), remote_addr=$2, status=$3 WHERE id=$1`, id, remote, status)
	return err
}

func (d *DB) ListC2Sessions(taskID int64, listenerID int64) ([]C2Session, error) {
	q := `SELECT s.id,s.listener_id,s.session_id,s.host,s.username,s.os,s.arch,s.pid,s.remote_addr,
s.status,s.first_seen,s.last_seen,s.meta
FROM c2_sessions s JOIN c2_listeners l ON l.id=s.listener_id WHERE 1=1`
	var args []any
	if taskID > 0 {
		args = append(args, taskID)
		q += ` AND l.task_id=$1`
	}
	if listenerID > 0 {
		args = append(args, listenerID)
		q += ` AND s.listener_id=$` + strconvItoa(len(args))
	}
	q += ` ORDER BY s.last_seen DESC LIMIT $` + strconvItoa(len(args)+1)
	args = append(args, resolveQueryLimit(0, 500, 0))
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []C2Session{}
	for rows.Next() {
		var s C2Session
		if err := rows.Scan(&s.ID, &s.ListenerID, &s.SessionID, &s.Host, &s.Username, &s.OS, &s.Arch,
			&s.PID, &s.RemoteAddr, &s.Status, &s.FirstSeen, &s.LastSeen, &s.Meta); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) GetC2Session(id int64) (*C2Session, error) {
	var s C2Session
	err := d.QueryRow(`SELECT id,listener_id,session_id,host,username,os,arch,pid,remote_addr,status,
first_seen,last_seen,meta FROM c2_sessions WHERE id=$1`, id).
		Scan(&s.ID, &s.ListenerID, &s.SessionID, &s.Host, &s.Username, &s.OS, &s.Arch, &s.PID,
			&s.RemoteAddr, &s.Status, &s.FirstSeen, &s.LastSeen, &s.Meta)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &s, err
}

// ErrC2SessionNotPending 表示会话不存在或已不在待审批状态（审批是单次状态迁移，
// 不给调用方「已批准」的假回执）。
var ErrC2SessionNotPending = errors.New("c2 session not pending")

// ApproveC2Session 把 pending 会话置 online 并返回（listener_id, "user@host"）。
// 只接受 pending：任务不存在/已审批/已拒绝都返回 ErrC2SessionNotPending。
func (d *DB) ApproveC2Session(id int64) (listenerID int64, who string, err error) {
	err = d.QueryRow(`UPDATE c2_sessions SET status='online' WHERE id=$1 AND status='pending'
RETURNING listener_id, username || '@' || host`, id).Scan(&listenerID, &who)
	if err == sql.ErrNoRows {
		return 0, "", ErrC2SessionNotPending
	}
	return listenerID, who, err
}

// RejectC2Session 把 pending 会话置 rejected（终态）并返回 (listener_id, host)。
// 拒绝必须推出 pending：留在 pending 等于还能被再次批准，也永远挂在待办列表。
func (d *DB) RejectC2Session(id int64) (listenerID int64, host string, err error) {
	err = d.QueryRow(`UPDATE c2_sessions SET status='rejected' WHERE id=$1 AND status='pending'
RETURNING listener_id, host`, id).Scan(&listenerID, &host)
	if err == sql.ErrNoRows {
		return 0, "", ErrC2SessionNotPending
	}
	return listenerID, host, err
}

func (d *DB) CreateC2Task(t *C2Task) error {
	return d.QueryRow(`INSERT INTO c2_tasks(session_id,command,status,approval_status)
VALUES($1,$2,'pending',$3) RETURNING id, created_at`, t.SessionID, t.Command, t.ApprovalStatus).
		Scan(&t.ID, &t.CreatedAt)
}

// TakePendingC2Tasks atomically marks up to limit approved tasks as delivered
// and returns them. SKIP LOCKED keeps concurrent polls from double-delivering.
func (d *DB) TakePendingC2Tasks(sessionID int64, limit int) ([]C2Task, error) {
	limit = resolveQueryLimit(limit, 5, 0)
	rows, err := d.Query(`UPDATE c2_tasks SET status='delivered', started_at=now()
WHERE id IN (SELECT id FROM c2_tasks WHERE session_id=$1 AND status='pending' AND approval_status='approved'
ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED)
RETURNING id, session_id, command, status, approval_status, created_at`, sessionID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []C2Task{}
	for rows.Next() {
		var t C2Task
		if err := rows.Scan(&t.ID, &t.SessionID, &t.Command, &t.Status, &t.ApprovalStatus, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

var ErrC2TaskNotOpen = errors.New("c2 task already finished")

func (d *DB) CompleteC2Task(id int64, status, output, errText string, truncated bool) error {
	if status == "" {
		status = "done"
	}
	res, err := d.Exec(`UPDATE c2_tasks SET status=$2, output=$3, error=$4, output_truncated=$5,
finished_at=now() WHERE id=$1 AND status IN ('pending','delivered','running')`,
		id, utf8Clean(status), utf8Clean(output), utf8Clean(errText), truncated)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrC2TaskNotOpen
	}
	return nil
}

// CompleteC2TaskForSession is the implant-facing completion path: the task must
// belong to the authenticated session, otherwise a compromised session could
// close another session's task.
func (d *DB) CompleteC2TaskForSession(sessionID, taskID int64, status, output, errText string, truncated bool) error {
	if status == "" {
		status = "done"
	}
	res, err := d.Exec(`UPDATE c2_tasks SET status=$3, output=$4, error=$5, output_truncated=$6,
finished_at=now() WHERE id=$2 AND session_id=$1 AND status IN ('delivered','running','pending')`,
		sessionID, taskID, utf8Clean(status), utf8Clean(output), utf8Clean(errText), truncated)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrC2TaskNotOpen
	}
	return nil
}

func (d *DB) CancelC2Task(id int64) error {
	_, err := d.Exec(`UPDATE c2_tasks SET status='cancelled', finished_at=now()
WHERE id=$1 AND status IN ('pending','delivered','running')`, id)
	return err
}

func (d *DB) SetC2TaskApproval(id int64, approval string) error {
	_, err := d.Exec(`UPDATE c2_tasks SET approval_status=$2 WHERE id=$1 AND status='pending'`, id, approval)
	return err
}

// ApproveC2Task 只批准仍在 pending 的任务；任务不存在或已终态返回 sql.ErrNoRows，
// 避免调用方拿到「已批准」的假回执但实际什么都没发生。
func (d *DB) ApproveC2Task(id int64) error {
	res, err := d.Exec(`UPDATE c2_tasks SET approval_status='approved' WHERE id=$1 AND status='pending'`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// RejectC2Task 拒绝待审批任务：置终态 cancelled（beacon 只取 approved 的 pending，
// 不会再下发），并返回会话/监听器供调用方写事件。任务不存在或已不在待审批状态
// 返回 sql.ErrNoRows。
func (d *DB) RejectC2Task(id int64) (sessionID, listenerID int64, err error) {
	err = d.QueryRow(`UPDATE c2_tasks t SET status='cancelled', approval_status='rejected', finished_at=now()
FROM c2_sessions s
WHERE t.id=$1 AND t.status='pending' AND s.id=t.session_id
RETURNING t.session_id, s.listener_id`, id).Scan(&sessionID, &listenerID)
	return sessionID, listenerID, err
}

// C2TaskExists 供 HTTP 层区分「任务不存在」(404) 与「存在但不在待审批状态」(409)。
func (d *DB) C2TaskExists(id int64) (bool, error) {
	var ok bool
	err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM c2_tasks WHERE id=$1)`, id).Scan(&ok)
	return ok, err
}

func (d *DB) ListC2Tasks(sessionID int64, limit int) ([]C2Task, error) {
	limit = resolveQueryLimit(limit, 100, 0)
	rows, err := d.Query(`SELECT id,session_id,command,status,approval_status,output,output_truncated,error,
created_at,started_at,finished_at FROM c2_tasks WHERE session_id=$1 ORDER BY id DESC LIMIT $2`, sessionID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []C2Task{}
	for rows.Next() {
		var t C2Task
		if err := rows.Scan(&t.ID, &t.SessionID, &t.Command, &t.Status, &t.ApprovalStatus, &t.Output,
			&t.OutputTruncated, &t.Error, &t.CreatedAt, &t.StartedAt, &t.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DB) AppendC2Event(e C2Event) error {
	_, err := d.Exec(`INSERT INTO c2_events(listener_id,session_id,level,category,message)
VALUES($1,$2,$3,$4,$5)`, e.ListenerID, e.SessionID, utf8Clean(e.Level), utf8Clean(e.Category), utf8Clean(e.Message))
	return err
}

func (d *DB) ListC2Events(listenerID int64, limit int) ([]C2Event, error) {
	limit = resolveQueryLimit(limit, 200, 0)
	rows, err := d.Query(`SELECT id,listener_id,session_id,level,category,message,created_at
FROM c2_events WHERE ($1=0 OR listener_id=$1) ORDER BY id DESC LIMIT $2`, listenerID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []C2Event{}
	for rows.Next() {
		var e C2Event
		if err := rows.Scan(&e.ID, &e.ListenerID, &e.SessionID, &e.Level, &e.Category, &e.Message, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// ListC2EventsForTask 直接按任务过滤事件（JOIN 监听器），避免「取全局最新 N 条再
// 过滤」在高事件量下丢掉本任务较早的事件。
func (d *DB) ListC2EventsForTask(taskID int64, limit int) ([]C2Event, error) {
	limit = resolveQueryLimit(limit, 200, 0)
	rows, err := d.Query(`SELECT e.id,e.listener_id,e.session_id,e.level,e.category,e.message,e.created_at
FROM c2_events e JOIN c2_listeners l ON l.id=e.listener_id
WHERE l.task_id=$1 ORDER BY e.id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []C2Event{}
	for rows.Next() {
		var e C2Event
		if err := rows.Scan(&e.ID, &e.ListenerID, &e.SessionID, &e.Level, &e.Category, &e.Message, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ApproveC2TaskRefs 与 ApproveC2Task 语义一致，只是额外返回会话/监听器以便写审批事件。
func (d *DB) ApproveC2TaskRefs(id int64) (sessionID, listenerID int64, err error) {
	err = d.QueryRow(`UPDATE c2_tasks t SET approval_status='approved'
FROM c2_sessions s
WHERE t.id=$1 AND t.status='pending' AND s.id=t.session_id
RETURNING t.session_id, s.listener_id`, id).Scan(&sessionID, &listenerID)
	return sessionID, listenerID, err
}
