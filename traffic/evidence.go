package traffic

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PinEvidence marks exchanges referenced by a finding so evidence-only cleanup never removes them.
func (t *Traffic) PinEvidence(ids []string) error {
	if t == nil || len(ids) == 0 {
		return nil
	}
	t.wmu.Lock()
	defer t.wmu.Unlock()
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer func() {
		if tx != nil {
			_ = tx.Rollback()
		}
	}()
	now := time.Now().Unix()
	for i, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO evidence_pins(exchange_id, pinned_at) VALUES(?,?)`, id, now); err != nil {
			return err
		}
		if i%500 == 499 {
			if err := tx.Commit(); err != nil {
				return err
			}
			tx = nil
			tx, err = t.db.Begin()
			if err != nil {
				return err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	tx = nil
	return nil
}

// EvidenceExchange exposes complete captured bodies only during the callback.
// Readers are closed before releasing the writer lock, so host deletion cannot
// remove a blob between its index lookup and its evidence copy.
type EvidenceExchange struct {
	ID, URL, Method, ContentType string
	TS                           int64
	Status                       int
	ReqHead, RespHead            string
	ReqLen, RespLen              int64
	ReqHash, RespHash            string
	Request, Response            io.Reader
}

func (t *Traffic) ReadEvidence(ctx context.Context, ids []string, consume func(EvidenceExchange) error) error {
	if t == nil {
		return errors.New("流量录制存储不可用")
	}
	for _, id := range ids {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := t.readEvidence(id, consume); err != nil {
			return fmt.Errorf("流量 %s: %w", id, err)
		}
	}
	return nil
}

func (t *Traffic) readEvidence(id string, consume func(EvidenceExchange) error) error {
	e := EvidenceExchange{ID: id}
	var legacy string
	var req, resp []byte
	var reqBlob, respBlob sql.NullString
	var legacyReqFile, legacyRespFile *os.File
	var reqBlobFile, respBlobFile *os.File
	var pinned []string
	defer func() {
		if legacyReqFile != nil {
			_ = legacyReqFile.Close()
		}
		if legacyRespFile != nil {
			_ = legacyRespFile.Close()
		}
		if reqBlobFile != nil {
			_ = reqBlobFile.Close()
		}
		if respBlobFile != nil {
			_ = respBlobFile.Close()
		}
		for _, h := range pinned {
			t.unpinBlobHash(h)
		}
	}()

	// Hold wmu only while querying SQLite and opening/pinning file descriptors so
	// consume(e) and blob streaming run lock-free.
	t.wmu.Lock()
	if err := t.db.QueryRow(`SELECT COALESCE(ts,0),COALESCE(url,''),COALESCE(method,''),COALESCE(status,0),COALESCE(content_type,''),COALESCE(req_len,0),COALESCE(resp_len,0),COALESCE(path,'') FROM exchanges WHERE id=?`, id).
		Scan(&e.TS, &e.URL, &e.Method, &e.Status, &e.ContentType, &e.ReqLen, &e.RespLen, &legacy); err != nil {
		t.wmu.Unlock()
		return err
	}
	err := t.db.QueryRow(`SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?`, id).
		Scan(&e.ReqHead, &req, &reqBlob, &e.RespHead, &resp, &respBlob)
	if errors.Is(err, sql.ErrNoRows) && legacy != "" {
		relClean := filepath.Clean(filepath.FromSlash(strings.TrimSpace(legacy)))
		if !filepath.IsLocal(relClean) {
			t.wmu.Unlock()
			return errors.New("旧流量路径无效")
		}
		r, err := os.Open(filepath.Join(t.dir, relClean, "request.http"))
		if err != nil {
			t.wmu.Unlock()
			return err
		}
		legacyReqFile = r
		p, err := os.Open(filepath.Join(t.dir, relClean, "response.http"))
		if err != nil {
			t.wmu.Unlock()
			return err
		}
		legacyRespFile = p
		t.wmu.Unlock()

		e.ReqHead, e.Request, err = splitLegacyEvidence(legacyReqFile)
		if err != nil {
			return err
		}
		e.RespHead, e.Response, err = splitLegacyEvidence(legacyRespFile)
		if err != nil {
			return err
		}
		return consume(e)
	}
	if err != nil {
		t.wmu.Unlock()
		return err
	}
	e.Request = bytes.NewReader(req)
	e.Response = bytes.NewReader(resp)
	if reqBlob.Valid && reqBlob.String != "" {
		t.pinBlobHash(reqBlob.String)
		pinned = append(pinned, reqBlob.String)
		f, _, err := t.Blob(reqBlob.String)
		if err != nil {
			t.wmu.Unlock()
			return err
		}
		reqBlobFile = f
		e.Request = f
		e.ReqHash = reqBlob.String
	}
	if respBlob.Valid && respBlob.String != "" {
		t.pinBlobHash(respBlob.String)
		pinned = append(pinned, respBlob.String)
		f, _, err := t.Blob(respBlob.String)
		if err != nil {
			t.wmu.Unlock()
			return err
		}
		respBlobFile = f
		e.Response = f
		e.RespHash = respBlob.String
	}
	t.wmu.Unlock()
	return consume(e)
}

func splitLegacyEvidence(r io.Reader) (string, io.Reader, error) {
	b := bufio.NewReader(r)
	var head strings.Builder
	for {
		line, err := b.ReadString('\n')
		if line == "\n" || line == "\r\n" {
			return head.String(), b, nil
		}
		head.WriteString(line)
		if head.Len() > 1<<20 {
			return "", nil, errors.New("旧流量报文头过大")
		}
		if errors.Is(err, io.EOF) {
			return head.String(), b, nil
		}
		if err != nil {
			return "", nil, err
		}
	}
}
