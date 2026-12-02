//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"os/user"
	"strings"

	"github.com/UserExistsError/conpty"
	"github.com/gliderlabs/ssh"
)

// conptySession — интерактивная ssh-сессия через ConPTY (Windows 10 1809+ /
// Server 2019+). Поднимаем cmd.exe через настоящий ConPTY, с пробросом размера окна и его изменений.
// Без реального ConPTY (голые pipe'ы) cmd.exe ведёт себя как при чтении
// batch-скрипта — построчным эхом, без посимвольного интерактивного ввода,
// поэтому набирать что-либо с клавиатуры не получается. ConPTY даёт
// настоящую консоль, как при обычном локальном логине.
// buildID — метка сборки, видна в логе и в сообщениях об ошибках шелла.
const buildID = "2026-12-02-conpty-retry"

func conptySession(s ssh.Session, ptyReq ssh.Pty, winCh <-chan ssh.Window) {
	// Список стартовых папок по порядку: shellDir (если существует), текущая
	// папка процесса, System32, корень диска, "без папки". Первая, с которой
	// CreateProcess сработал, побеждает; если не сработала ни одна — в
	// сообщении об ошибке покажем все попытки и контекст (пользователь, cwd).
	startDirWarn := ""
	var cands []string
	if shellStartDir != "" {
		if st, err := os.Stat(shellStartDir); err == nil && st.IsDir() {
			cands = append(cands, shellStartDir)
		} else {
			log.Printf("sshd: shellDir %q недоступна (%v) — пробую запасные папки", shellStartDir, err)
			startDirWarn = "[winssh-tunnel] shellDir не существует: " + shellStartDir + " — проверь shellDir в конфиге.\r\n"
		}
	}
	if wd, err := os.Getwd(); err == nil {
		cands = append(cands, wd)
	}
	sysRoot := os.Getenv("SystemRoot")
	if sysRoot == "" {
		sysRoot = `C:\Windows`
	}
	cands = append(cands, sysRoot+`\System32`, `C:\`, "")

	var cpty *conpty.ConPty
	var attempts []string
	seen := map[string]bool{}
	for _, d := range cands {
		if seen[d] {
			continue
		}
		seen[d] = true
		opts := []conpty.ConPtyOption{
			conpty.ConPtyDimensions(ptyReq.Window.Width, ptyReq.Window.Height),
		}
		if d != "" {
			opts = append(opts, conpty.ConPtyWorkDir(d))
		}
		c, err := conpty.Start("cmd.exe", opts...)
		if err == nil {
			cpty = c
			log.Printf("sshd: ConPTY запущен, стартовая папка %q (build %s)", d, buildID)
			break
		}
		log.Printf("sshd: ConPTY не стартовал с папкой %q: %v", d, err)
		attempts = append(attempts, fmt.Sprintf("  папка %q: %v", d, err))
	}
	if cpty == nil {
		who := "?"
		if u, err := user.Current(); err == nil {
			who = u.Username
		}
		cwd, _ := os.Getwd()
		failSession(s, fmt.Sprintf("Не удалось запустить шелл (build %s, ptyW=%d ptyH=%d, user=%s, cwd=%q):\r\n%s\r\n",
			buildID, ptyReq.Window.Width, ptyReq.Window.Height, who, cwd, strings.Join(attempts, "\r\n")))
		return
	}
	defer cpty.Close()

	// Все процессы сессии — в Job Object с KILL_ON_JOB_CLOSE: после выхода из
	// функции (выход из шелла, закрытие окна клиента, обрыв связи) в системе
	// не остаётся ни cmd.exe, ни того, что из него запускали.
	job := newKillJob()
	defer job.kill()
	job.addPid(uint32(cpty.Pid()), "cmd.exe")

	// cmd.exe по умолчанию пишет в OEM-кодировке консоли (обычно CP866 на
	// русской Windows), а SSH-клиенты (PuTTY/KiTTY и т.д.) чаще всего ждут
	// UTF-8 — отсюда кракозябры на кириллице. Переключаем кодовую страницу
	// сразу после старта. ПЕРВЫЕ ДВЕ СТРОКИ баннера ("Microsoft Windows
	// [Version...]" и copyright) cmd.exe успевает напечатать ДО того, как
	// прочитает эту команду — они могут остаться в старой кодировке разово
	// при каждом подключении, это чисто косметика. Всё, что после —
	// приглашение, вывод команд, реальный ввод — уже корректный UTF-8.
	_, _ = cpty.Write([]byte("chcp 65001>nul\r\n"))
	if startDirWarn != "" {
		_, _ = io.WriteString(s, startDirWarn)
	}

	// Контекст сессии отменяется при обрыве соединения; плюс отменяем сами,
	// если клиент закрыл ввод (закрыл канал, не закрывая соединение).
	ctx, cancel := context.WithCancel(s.Context())
	defer cancel()

	// ssh-клиент -> cmd.exe
	go func() {
		io.Copy(cpty, s)
		cancel()
	}()
	// cmd.exe -> ssh-клиент
	go io.Copy(s, cpty)

	// изменения размера окна (например, растянул терминал) прокидываем в ConPTY
	go func() {
		for win := range winCh {
			cpty.Resize(win.Width, win.Height)
		}
	}()

	// Раньше тут было cpty.Wait(context.Background()) — оно никогда не
	// замечало уход клиента, и cmd.exe оставался висеть после закрытия окна.
	code, err := cpty.Wait(ctx)
	if ctx.Err() != nil {
		log.Printf("sshd: клиент %s отключился — завершаю шелл", s.RemoteAddr())
		return // defer: job.kill() убьёт cmd.exe и потомков, затем cpty.Close()
	}
	if err != nil {
		log.Println("sshd: ошибка ожидания процесса:", err)
	}
	s.Exit(int(code))
}
