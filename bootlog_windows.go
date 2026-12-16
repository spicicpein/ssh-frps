//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
)

// ═══════════════════════════════════════════════════════════════════════
//  Диагностика запуска службы. Если служба «не ответила вовремя» (ошибка 1053),
//  Windows не говорит почему. Поэтому самые ранние шаги записываются в файл
//  winssh-tunnel-boot.log рядом с exe — ещё до разбора конфига. По нему видно,
//  докуда дошёл процесс: дошёл ли до init (значит, зависимости загрузились),
//  до main, до svc.Run, запустилось ли приложение.
//  Пишется ТОЛЬКО при запуске из SCM (как служба) И при явном флаге --log —
//  без него на диск ничего не пишем. Обычный запуск не затронут в любом случае.
//  Файл ограничен 128 КБ (при превышении обнуляется).
// ═══════════════════════════════════════════════════════════════════════

const bootLogMax = 128 << 10

var bootLogPath string

func bootLog(format string, args ...any) {
	if bootLogPath == "" {
		return
	}
	if st, err := os.Stat(bootLogPath); err == nil && st.Size() > bootLogMax {
		_ = os.Remove(bootLogPath)
	}
	f, err := os.OpenFile(bootLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s pid=%d %s\n", time.Now().Format("2006-01-02 15:04:05.000"), os.Getpid(), fmt.Sprintf(format, args...))
}

func init() {
	if ok, err := svc.IsWindowsService(); err != nil || !ok {
		return
	}
	if !parseArgs(os.Args[1:]).Log {
		return
	}
	if exe, err := os.Executable(); err == nil {
		bootLogPath = filepath.Join(filepath.Dir(exe), "winssh-tunnel-boot.log")
	}
	bootLog("init: пакеты загружены, запуск как служба; args=%q", os.Args)
}
