package main

import (
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var backupName = regexp.MustCompile(`^(sslchecker|pre-restore)-\d{8}-\d{6}(-\d+)?\.db$`)

func (s *Store) Backup(now time.Time) (string, error) {
	name := "sslchecker-" + now.UTC().Format("20060102-150405") + ".db"
	dest := filepath.Join(s.backupDir, name)
	if _, err := os.Stat(dest); err == nil {
		name = fmt.Sprintf("sslchecker-%s-%d.db", now.UTC().Format("20060102-150405"), now.Nanosecond()/1000)
		dest = filepath.Join(s.backupDir, name)
	}
	if err := s.snapshot(dest); err != nil {
		return "", err
	}
	return dest, nil
}

func (s *Store) snapshot(dest string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.snapshotLocked(dest)
}

func (s *Store) snapshotLocked(dest string) error {
	if err := os.MkdirAll(filepath.Dir(dest), 0o700); err != nil {
		return err
	}
	partial := dest + ".partial"
	_ = os.Remove(partial)
	quoted := strings.ReplaceAll(partial, "'", "''")
	if _, err := s.db.Exec(`VACUUM INTO '` + quoted + `'`); err != nil {
		_ = os.Remove(partial)
		return fmt.Errorf("备份失败: %w", err)
	}
	if err := integrityFile(partial); err != nil {
		_ = os.Remove(partial)
		return err
	}
	if err := os.Chmod(partial, 0o600); err != nil {
		_ = os.Remove(partial)
		return err
	}
	if err := os.Rename(partial, dest); err != nil {
		_ = os.Remove(partial)
		return err
	}
	return nil
}

func integrityFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	header := make([]byte, 16)
	if _, err := io.ReadFull(f, header); err != nil {
		f.Close()
		return fmt.Errorf("备份文件不完整")
	}
	f.Close()
	if string(header) != "SQLite format 3\x00" {
		return fmt.Errorf("备份不是 SQLite 数据库")
	}
	db, err := sql.Open("sqlite", "file:"+filepath.ToSlash(path)+"?mode=ro")
	if err != nil {
		return err
	}
	defer db.Close()
	var res string
	if err := db.QueryRow(`PRAGMA integrity_check`).Scan(&res); err != nil {
		return err
	}
	if res != "ok" {
		return fmt.Errorf("完整性检查失败: %s", res)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='domains'`).Scan(&n); err != nil {
		return err
	}
	if n != 1 {
		return fmt.Errorf("这不是 go-sslchecker 的数据库")
	}
	return nil
}

func (s *Store) ListBackups() ([]BackupFile, error) {
	entries, err := os.ReadDir(s.backupDir)
	if err != nil {
		return nil, err
	}
	var out []BackupFile
	for _, e := range entries {
		if e.IsDir() || !backupName.MatchString(e.Name()) {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, BackupFile{Name: e.Name(), ModTime: info.ModTime(), Size: info.Size()})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name > out[j].Name })
	return out, nil
}

func (s *Store) BackupPath(name string) (string, error) {
	if !backupName.MatchString(name) || name != filepath.Base(name) {
		return "", fmt.Errorf("备份文件名无效")
	}
	path := filepath.Join(s.backupDir, name)
	if _, err := os.Stat(path); err != nil {
		return "", fmt.Errorf("备份不存在")
	}
	return path, nil
}

func (s *Store) PruneBackups(keep int) error {
	if keep < 1 {
		keep = 1
	}
	files, err := s.ListBackups()
	if err != nil {
		return err
	}
	if len(files) <= keep {
		return nil
	}
	for _, f := range files[keep:] {
		path, err := s.BackupPath(f.Name)
		if err != nil {
			continue
		}
		_ = os.Remove(path)
	}
	return nil
}

func (s *Store) Restore(src string) error {
	if err := integrityFile(src); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pre := filepath.Join(s.backupDir, "pre-restore-"+time.Now().UTC().Format("20060102-150405")+".db")
	if err := s.snapshotLocked(pre); err != nil {
		return fmt.Errorf("恢复前备份当前数据失败: %w", err)
	}
	if err := s.db.Close(); err != nil {
		return err
	}
	s.db = nil
	_ = os.Remove(s.path + "-wal")
	_ = os.Remove(s.path + "-shm")
	if err := copyFile(src, s.path); err != nil {
		_ = copyFile(pre, s.path)
		if db, oerr := openDB(s.path); oerr == nil {
			s.db = db
		}
		return err
	}
	_ = os.Chmod(s.path, 0o600)
	db, err := openDB(s.path)
	if err != nil {
		_ = copyFile(pre, s.path)
		if db2, oerr := openDB(s.path); oerr == nil {
			s.db = db2
		}
		return err
	}
	s.db = db
	return s.migrate()
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}
