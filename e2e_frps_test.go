package main

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/gofrp/tiny-frpc/pkg/config"
)

// Сквозной тест против НАСТОЯЩЕГО frps 0.55.1: поднимает его процесс и проверяет
// каждый транспорт — через прокси frps идёт эхо до локального сервиса.
// Запуск:  FRPS_BIN=/путь/к/frps go test -run E2E -v .
// Без FRPS_BIN тест пропускается.

func freeTCPPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func freeUDPPort(t *testing.T) int {
	t.Helper()
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.LocalAddr().(*net.UDPAddr).Port
}

func echoVia(t *testing.T, host string, remotePort int, msg string) error {
	var last error
	for i := 0; i < 120; i++ { // регистрация прокси на frps асинхронна; переключение до ~30 с
		c, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, remotePort), time.Second)
		if err == nil {
			_ = c.SetDeadline(time.Now().Add(2 * time.Second))
			_, err = c.Write([]byte(msg))
			buf := make([]byte, len(msg))
			if err == nil {
				_, err = readFull(c, buf)
			}
			c.Close()
			if err == nil && string(buf) == msg {
				return nil
			}
			if err == nil {
				err = fmt.Errorf("эхо %q != %q", buf, msg)
			}
		}
		last = err
		time.Sleep(250 * time.Millisecond)
	}
	return last
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func TestE2EFrpsTransports(t *testing.T) {
	bin := os.Getenv("FRPS_BIN")
	if bin == "" {
		t.Skip("FRPS_BIN не задан")
	}
	useTempKey(t)
	dir := t.TempDir()
	tcpPort, kcpPort, quicPort, sshPort := freeTCPPort(t), freeUDPPort(t), freeUDPPort(t), freeTCPPort(t)

	frpsCfg := fmt.Sprintf(`
bindPort = %d
kcpBindPort = %d
quicBindPort = %d
auth.token = "e2e-token"
sshTunnelGateway.bindPort = %d
sshTunnelGateway.autoGenPrivateKeyPath = %q
`, tcpPort, kcpPort, quicPort, sshPort, filepath.Join(dir, "gw_key"))
	cfgPath := filepath.Join(dir, "frps.toml")
	if err := os.WriteFile(cfgPath, []byte(frpsCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-c", cfgPath)
	cmd.Dir = dir
	if testing.Verbose() {
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	for _, port := range []int{tcpPort, sshPort} { // ждём запуска всех слушателей
		for i := 0; i < 80; i++ {
			if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond); err == nil {
				c.Close()
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	}

	echo := startEcho(t)
	_, echoPort, _ := net.SplitHostPort(echo)

	cases := []struct {
		proto string
		port  int
	}{
		{protoSSH, sshPort},
		{protoTCP, tcpPort},
		{protoWebsocket, tcpPort},
		{protoKCP, kcpPort},
		{protoQUIC, quicPort},
	}
	for _, tc := range cases {
		tc := tc
		t.Run(tc.proto, func(t *testing.T) {
			remote := freeTCPPort(t)
			clientCfg := fmt.Sprintf(`
serverAddr = "127.0.0.1"
serverPort = %d
auth.token = "e2e-token"

[[proxies]]
name = "echo-%s"
type = "tcp"
localIP = "127.0.0.1"
localPort = %s
remotePort = %d
`, tc.port, tc.proto, echoPort, remote)
			path := filepath.Join(t.TempDir(), "frpc.toml")
			if err := os.WriteFile(path, []byte(clientCfg), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, proxyCfgs, visitorCfgs, _, err := config.LoadClientConfig(path, false)
			if err != nil {
				t.Fatal(err)
			}
			env := &tunnelEnv{
				cfg: cfg, proxyCfgs: proxyCfgs, visitorCfgs: visitorCfgs,
				nativeLoad: newNativeLoader(path),
				chain:      []namedDialer{{name: "прямое", dial: plainDial}},
				probeTTL:   time.Millisecond,
			}
			servers := listServers("127.0.0.1", tc.port, tc.proto, nil)
			targets := buildTargets(env, servers)

			if !targets[0].probe() {
				t.Fatalf("probe(%s) = false", tc.proto)
			}
			sess, err := targets[0].open()
			if err != nil {
				t.Fatalf("open(%s): %v", tc.proto, err)
			}
			if err := echoVia(t, "127.0.0.1", remote, "ping-"+tc.proto); err != nil {
				sess.Close()
				t.Fatalf("эхо через %s: %v", tc.proto, err)
			}
			sess.Close()
			select {
			case <-sess.Done():
			case <-time.After(5 * time.Second):
				t.Fatal("Done не закрылся после Close")
			}
		})
	}
}

func TestE2EWrongTokenRejected(t *testing.T) {
	bin := os.Getenv("FRPS_BIN")
	if bin == "" {
		t.Skip("FRPS_BIN не задан")
	}
	dir := t.TempDir()
	tcpPort := freeTCPPort(t)
	cfgPath := filepath.Join(dir, "frps.toml")
	_ = os.WriteFile(cfgPath, []byte(fmt.Sprintf("bindPort = %d\nauth.token = \"right\"\n", tcpPort)), 0o600)
	cmd := exec.Command(bin, "-c", cfgPath)
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	time.Sleep(800 * time.Millisecond)

	path := filepath.Join(dir, "frpc.toml")
	_ = os.WriteFile(path, []byte(fmt.Sprintf("serverAddr=\"127.0.0.1\"\nserverPort=%d\nauth.token=\"wrong\"\n[[proxies]]\nname=\"x\"\ntype=\"tcp\"\nlocalPort=1\nremotePort=%d\n", tcpPort, freeTCPPort(t)+1)), 0o600)
	cfg, p, v, _, err := config.LoadClientConfig(path, false)
	if err != nil {
		t.Fatal(err)
	}
	env := &tunnelEnv{cfg: cfg, proxyCfgs: p, visitorCfgs: v, nativeLoad: newNativeLoader(path),
		chain: []namedDialer{{name: "прямое", dial: plainDial}}, probeTTL: time.Millisecond}
	targets := buildTargets(env, listServers("127.0.0.1", tcpPort, protoTCP, nil))
	if sess, err := targets[0].open(); err == nil {
		sess.Close()
		t.Fatal("frps должен отклонить неверный токен")
	}
	if targets[0].probe() {
		t.Fatal("probe не должен считать сервер доступным при неверном токене")
	}
}

// startFrps запускает настоящий frps; возвращает функцию остановки.
func startFrps(t *testing.T, bin, dir, extraCfg string, tcpPort int) (stop func()) {
	t.Helper()
	cfgPath := filepath.Join(dir, fmt.Sprintf("frps-%d.toml", tcpPort))
	if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("bindPort = %d\nauth.token = \"e2e-token\"\n%s", tcpPort, extraCfg)), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-c", cfgPath)
	cmd.Dir = dir
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 80; i++ {
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort), 200*time.Millisecond); err == nil {
			c.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	var once bool
	stop = func() {
		if !once {
			once = true
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	}
	t.Cleanup(stop)
	return stop
}

// Режим primary на двух настоящих frps: основной — KCP, резервный — TCP.
// Гасим основной -> туннель уходит на резервный; поднимаем -> возвращается.
func TestE2EPrimaryFailoverAndReturn(t *testing.T) {
	bin := os.Getenv("FRPS_BIN")
	if bin == "" {
		t.Skip("FRPS_BIN не задан")
	}
	dir := t.TempDir()
	portA, portB := freeTCPPort(t), freeTCPPort(t)
	// Оба frps на одной машине: чтобы remotePort не конфликтовал, у каждого свой
	// адрес привязки прокси (на разных VPS это не нужно).
	cfgA := fmt.Sprintf("kcpBindPort = %d\nproxyBindAddr = \"127.0.0.1\"\n", portA) // UDP-порт = тот же номер, что и TCP
	stopA := startFrps(t, bin, dir, cfgA, portA)
	startFrps(t, bin, dir, "proxyBindAddr = \"127.0.0.2\"\n", portB)

	echo := startEcho(t)
	_, echoPort, _ := net.SplitHostPort(echo)
	remote := freeTCPPort(t)
	clientCfg := fmt.Sprintf(`
serverAddr = "127.0.0.1"
serverPort = %d
auth.token = "e2e-token"
transport.tcpMuxKeepaliveInterval = 2

[[proxies]]
name = "echo"
type = "tcp"
localIP = "127.0.0.1"
localPort = %s
remotePort = %d
`, portA, echoPort, remote)
	path := filepath.Join(dir, "frpc.toml")
	_ = os.WriteFile(path, []byte(clientCfg), 0o600)
	cfg, p, v, _, err := config.LoadClientConfig(path, false)
	if err != nil {
		t.Fatal(err)
	}
	env := &tunnelEnv{cfg: cfg, proxyCfgs: p, visitorCfgs: v, nativeLoad: newNativeLoader(path),
		chain: []namedDialer{{name: "прямое", dial: plainDial}}, probeTTL: 50 * time.Millisecond}
	servers := listServers("127.0.0.1", portA, protoKCP, []frpsServerCfg{{Addr: "127.0.0.1", Port: portB, Protocol: "tcp"}})
	targets := buildTargets(env, servers)

	e := &tunnelEngine{tm: engineTimings{retryDelay: 500 * time.Millisecond, reconnectWait: 200 * time.Millisecond, probeInterval: 400 * time.Millisecond}, logf: t.Logf}
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go e.runPriority(stop, targets, true)

	// 1) основной (KCP) работает
	if err := echoVia(t, "127.0.0.1", remote, "via-A-1"); err != nil {
		t.Fatalf("через основной: %v", err)
	}
	// 2) гасим основной — должен подняться резервный (TCP) на ТОМ ЖЕ remotePort
	stopA()
	if err := echoVia(t, "127.0.0.2", remote, "via-B"); err != nil {
		t.Fatalf("после падения основного (резервный не поднялся): %v", err)
	}
	// 3) основной вернулся — туннель возвращается на него, резервный закрывается
	startFrps(t, bin, dir, cfgA, portA)
	deadline := time.Now().Add(40 * time.Second)
	for {
		time.Sleep(300 * time.Millisecond)
		if tryEcho("127.0.0.1", remote) == nil && tryEcho("127.0.0.2", remote) != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("возврат на основной не произошёл (A=%v, B=%v)", tryEcho("127.0.0.1", remote), tryEcho("127.0.0.2", remote))
		}
	}
}

func tryEcho(host string, port int) error {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", host, port), time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("x")); err != nil {
		return err
	}
	b := make([]byte, 1)
	_, err = readFull(c, b)
	return err
}
