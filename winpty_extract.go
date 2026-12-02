package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
)

// embeddedFile — файл, встроенный в exe, и его ожидаемый SHA-256. Хеш
// проверяется и у встроенных данных (защита от подмены при сборке), и у уже
// лежащего на диске файла (чтобы не перезаписывать то, что и так правильное, и
// заменить повреждённое/устаревшее).
type embeddedFile struct {
	Name   string
	SHA256 string
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// extractEmbedded кладёт файлы из fsys (папка srcDir) в dstDir. Уже лежащие на
// диске файлы с правильным хешем не трогаются. Запись — через временный файл и
// переименование, чтобы недописанный файл никогда не оказался под настоящим
// именем. Возвращает ошибку, если нужный файл не удалось получить.
func extractEmbedded(fsys fs.FS, srcDir, dstDir string, files []embeddedFile) error {
	for _, f := range files {
		data, err := fs.ReadFile(fsys, srcDir+"/"+f.Name)
		if err != nil {
			return fmt.Errorf("встроенный файл %s не найден: %w", f.Name, err)
		}
		if got := sha256Hex(data); got != f.SHA256 {
			return fmt.Errorf("встроенный %s повреждён (SHA-256 %s, ожидался %s)", f.Name, got, f.SHA256)
		}
		dst := filepath.Join(dstDir, f.Name)
		if cur, err := os.ReadFile(dst); err == nil && bytes.Equal(cur, data) {
			continue // уже на месте и верный
		}
		tmp := fmt.Sprintf("%s.tmp%d", dst, os.Getpid())
		if err := os.WriteFile(tmp, data, 0o755); err != nil {
			return fmt.Errorf("не могу записать %s: %w", dst, err)
		}
		if err := os.Rename(tmp, dst); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("не могу заменить %s (файл занят?): %w", dst, err)
		}
		log.Printf("sshd: распаковал %s (%d байт) в %s", f.Name, len(data), dstDir)
	}
	return nil
}
