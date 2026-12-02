package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/gliderlabs/ssh"
)

// fakeFrps — минимальный SSH-сервер, похожий на gateway frps: принимает любой
// ключ, отвечает успехом на tcpip-forward и на exec-команду регистрации.
type fakeFrps struct {
	addr string
	ln   net.Listener
	mu   sync.Mutex
	conn gossh.Conn
	got  chan struct{} // закрывается после регистрации (exec)
}

func startFakeFrps(t *testing.T) *fakeFrps {
	t.Helper()
	f := &fakeFrps{got: make(chan struct{})}
	var once sync.Once
	srv := &ssh.Server{
		PublicKeyHandler: func(ssh.Context, ssh.PublicKey) bool { return true },
		Handler: func(s ssh.Session) {
			once.Do(func() { close(f.got) })
			<-s.Context().Done()
		},
		RequestHandlers: map[string]ssh.RequestHandler{
			"tcpip-forward": func(ctx ssh.Context, _ *ssh.Server, req *gossh.Request) (bool, []byte) {
				f.mu.Lock()
				f.conn, _ = ctx.Value(ssh.ContextKeyConn).(gossh.Conn)
				f.mu.Unlock()
				return true, nil
			},
		},
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := gossh.NewSignerFromKey(priv)
	srv.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.ln, f.addr = ln, ln.Addr().String()
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return f
}

// push имитирует внешнее подключение к remotePort: frps открывает канал.
func (f *fakeFrps) push(t *testing.T, payload string) string {
	t.Helper()
	f.mu.Lock()
	c := f.conn
	f.mu.Unlock()
	msg := gossh.Marshal(struct {
		DestAddr   string
		DestPort   uint32
		OriginAddr string
		OriginPort uint32
	}{"0.0.0.0", 80, "203.0.113.5", 12345})
	ch, reqs, err := c.OpenChannel("forwarded-tcpip", msg)
	if err != nil {
		t.Fatal(err)
	}
	go gossh.DiscardRequests(reqs)
	defer ch.Close()
	if _, err := ch.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, len(payload))
	if _, err := io.ReadFull(ch, buf); err != nil {
		t.Fatal(err)
	}
	return string(buf)
}

func useTempKey(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	_ = os.MkdirAll(filepath.Join(home, ".ssh"), 0o700)
	clientKeyPathOverride = filepath.Join(home, ".ssh", "id_rsa")
	t.Cleanup(func() { clientKeyPathOverride = "" })
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, err := gossh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".ssh", "id_rsa"), pem.EncodeToMemory(blk), 0o600); err != nil {
		t.Fatal(err)
	}
}

func startEcho(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); io.Copy(c, c) }()
		}
	}()
	return ln.Addr().String()
}

func plainDial(target string) (net.Conn, error) { return net.DialTimeout("tcp", target, 3*time.Second) }

func TestTunnelClientConnectServeClose(t *testing.T) {
	useTempKey(t)
	f := startFakeFrps(t)
	local := startEcho(t)

	tc, err := newSSHTunnelClient(local, f.addr, "tcp --proxy_name x", plainDial)
	if err != nil {
		t.Fatal(err)
	}
	if err := tc.Connect(); err != nil {
		t.Fatal(err)
	}
	go tc.Serve()
	select {
	case <-f.got:
	case <-time.After(2 * time.Second):
		t.Fatal("команда регистрации не дошла до frps")
	}
	if got := f.push(t, "hello"); got != "hello" {
		t.Fatalf("эхо через туннель: %q", got)
	}
	tc.Close()
	select {
	case <-tc.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("Done не закрылся после Close")
	}
	tc.Close() // повторный Close безопасен
}

// blackhole — соединение, которое после включения флага перестаёт доставлять
// данные в обе стороны (тихий обрыв без RST).
type blackholeConn struct {
	net.Conn
	mu  sync.Mutex
	off bool
}

func (b *blackholeConn) isOff() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.off }
func (b *blackholeConn) Write(p []byte) (int, error) {
	if b.isOff() {
		return len(p), nil
	}
	return b.Conn.Write(p)
}
func (b *blackholeConn) Read(p []byte) (int, error) {
	for b.isOff() {
		time.Sleep(10 * time.Millisecond)
	}
	return b.Conn.Read(p)
}

func TestTunnelClientKeepaliveDetectsSilentDrop(t *testing.T) {
	useTempKey(t)
	f := startFakeFrps(t)
	local := startEcho(t)
	oldI, oldT := keepaliveInterval, keepaliveTimeout
	keepaliveInterval, keepaliveTimeout = 50*time.Millisecond, 50*time.Millisecond
	defer func() { keepaliveInterval, keepaliveTimeout = oldI, oldT }()

	var bh *blackholeConn
	dial := func(target string) (net.Conn, error) {
		c, err := plainDial(target)
		bh = &blackholeConn{Conn: c}
		return bh, err
	}
	tc, err := newSSHTunnelClient(local, f.addr, "tcp --proxy_name x", dial)
	if err != nil {
		t.Fatal(err)
	}
	if err := tc.Connect(); err != nil {
		t.Fatal(err)
	}
	go tc.Serve()

	bh.mu.Lock()
	bh.off = true // «кабель выдернули»
	bh.mu.Unlock()

	select {
	case <-tc.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("keepalive не обнаружил тихий обрыв")
	}
}

func TestConnectFailsOnSilentServer(t *testing.T) {
	useTempKey(t)
	old := handshakeTimeout
	handshakeTimeout = 500 * time.Millisecond
	defer func() { handshakeTimeout = old }()
	ln, _ := net.Listen("tcp", "127.0.0.1:0") // принимает TCP и молчит
	defer ln.Close()
	go func() {
		for {
			if _, err := ln.Accept(); err != nil {
				return
			}
		}
	}()
	tc, _ := newSSHTunnelClient("127.0.0.1:1", ln.Addr().String(), "x", plainDial)
	start := time.Now()
	if err := tc.Connect(); err == nil {
		t.Fatal("ожидалась ошибка")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("Connect завис: %v", time.Since(start))
	}
}
