//go:build windows

package main

import (
	"embed"
	"sync"
)

// winptyFS — winpty 0.4.3 (msvc2015, x64) целиком внутри exe. Источник и
// хеши — в BUILD.md. Нужны только на системах без ConPTY (Windows 7/8/8.1,
// Server 2008R2–2012R2, Windows 10 до 1809); на остальных не используются и
// на диск не пишутся.
//
//go:embed assets/winpty/winpty.dll assets/winpty/winpty-agent.exe
var winptyFS embed.FS

var winptyFiles = []embeddedFile{
	{Name: "winpty.dll", SHA256: "936f611c2129600d35ab7aad45546a837f4f3a9ca7f673e5d66b48c313b9cd75"},
	{Name: "winpty-agent.exe", SHA256: "9add1a61155ec47cf6f347faf776b746eebbde1dc9360d81b8a909da34650642"},
}

var winptyMu sync.Mutex

// ensureWinpty гарантирует, что winpty.dll и winpty-agent.exe лежат в dir
// (папка рядом с exe — видимое место, не Temp/AppData). Безопасно вызывать из
// параллельных сессий.
func ensureWinpty(dir string) error {
	winptyMu.Lock()
	defer winptyMu.Unlock()
	return extractEmbedded(winptyFS, "assets/winpty", dir, winptyFiles)
}
