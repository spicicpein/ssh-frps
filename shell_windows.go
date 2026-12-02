//go:build windows

package main

import (
	"io"
	"log"
	"os"
	"os/exec"
	"strings"

	"github.com/UserExistsError/conpty"
	"github.com/gliderlabs/ssh"
)

// sessionHandler — обработчик ssh-сессии (не sftp) на Windows. ОДИН exe на все
// версии Windows (7 / 8 / 8.1 / 10 / 11 / Server 2008R2 и новее): режим
// выбирается при каждом входе автоматически.
//   - команда без PTY ("ssh host команда") — обычный процесс без терминала;
//   - PTY запрошен и ConPTY есть (Windows 10 1809+) — настоящий ConPTY;
//   - PTY запрошен, ConPTY нет (старые системы) — встроенный winpty
//     (см. shell_windows_winpty.go, winpty_assets_windows.go).
func sessionHandler(s ssh.Session) {
	ptyReq, winCh, isPty := s.Pty()
	if !isPty {
		runPlain(s)
		return
	}
	if conpty.IsConPtyAvailable() {
		conptySession(s, ptyReq, winCh)
		return
	}
	log.Println("sshd: ConPTY недоступен на этой версии Windows — интерактивный шелл через встроенный winpty")
	winptySession(s, ptyReq, winCh)
}

// runPlain выполняет одну команду без псевдотерминала — как обычный
// "ssh host команда" в скриптах. ConPTY тут не нужен, это просто процесс
// с перенаправленным вводом/выводом.
func runPlain(s ssh.Session) {
	cmdline := strings.Join(s.Command(), " ")
	if cmdline == "" {
		io.WriteString(s, "PTY не запрошен и команда не указана — сделай ssh -t для интерактивного шелла.\r\n")
		s.Exit(1)
		return
	}
	// Та же история с кракозябрами, что в интерактивном режиме — cmd.exe
	// пишет в OEM-кодировке, SSH-клиент ждёт UTF-8. chcp>nul && ... не
	// оставляет служебного вывода, только результат самой команды.
	cmd := exec.Command("cmd.exe", "/c", "chcp 65001>nul && "+cmdline)
	if st, err := os.Stat(shellStartDir); shellStartDir != "" && err == nil && st.IsDir() {
		cmd.Dir = shellStartDir
	}
	cmd.Stdin = s
	cmd.Stdout = s
	cmd.Stderr = s.Stderr()
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			s.Exit(exitErr.ExitCode())
			return
		}
		io.WriteString(s.Stderr(), err.Error()+"\r\n")
		s.Exit(1)
		return
	}
	s.Exit(0)
}
