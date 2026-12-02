package main

import (
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"
)

func TestExtractEmbedded(t *testing.T) {
	data := []byte("hello winpty")
	fsys := fstest.MapFS{"a/x.dll": {Data: data}}
	files := []embeddedFile{{Name: "x.dll", SHA256: sha256Hex(data)}}
	dir := t.TempDir()

	if err := extractEmbedded(fsys, "a", dir, files); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "x.dll"))
	if string(got) != string(data) {
		t.Fatalf("content mismatch: %q", got)
	}

	// повреждённый файл на диске заменяется
	os.WriteFile(filepath.Join(dir, "x.dll"), []byte("broken"), 0o644)
	if err := extractEmbedded(fsys, "a", dir, files); err != nil {
		t.Fatal(err)
	}
	got, _ = os.ReadFile(filepath.Join(dir, "x.dll"))
	if string(got) != string(data) {
		t.Fatalf("not repaired: %q", got)
	}

	// временных файлов не остаётся
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("leftover files: %v", ents)
	}

	// неверный хеш встроенных данных — ошибка, на диск ничего не пишется
	dir2 := t.TempDir()
	bad := []embeddedFile{{Name: "x.dll", SHA256: "00"}}
	if err := extractEmbedded(fsys, "a", dir2, bad); err == nil {
		t.Fatal("ожидалась ошибка проверки хеша")
	}
	if ents, _ := os.ReadDir(dir2); len(ents) != 0 {
		t.Fatalf("файл записан несмотря на ошибку: %v", ents)
	}

	// отсутствующий встроенный файл
	if err := extractEmbedded(fsys, "a", dir2, []embeddedFile{{Name: "nope", SHA256: "00"}}); err == nil {
		t.Fatal("ожидалась ошибка: файла нет")
	}
}
