package main

import (
	"errors"
	"sync"
	"testing"
	"time"

	toml "github.com/pelletier/go-toml/v2"
)

// ── фейковые frps ────────────────────────────────────────────────────────

type fakeSession struct {
	addr   string
	done   chan struct{}
	once   sync.Once
	closed bool
	srv    *fakeNet
}

func (s *fakeSession) Done() <-chan struct{} { return s.done }
func (s *fakeSession) Close() {
	s.once.Do(func() {
		s.srv.mu.Lock()
		s.closed = true
		s.srv.mu.Unlock()
		close(s.done)
	})
}
func (s *fakeSession) kill() { s.once.Do(func() { close(s.done) }) } // обрыв «снаружи»

type fakeNet struct {
	mu       sync.Mutex
	up       map[string]bool
	sessions map[string][]*fakeSession
	events   []string
}

func newFakeNet(up ...string) *fakeNet {
	n := &fakeNet{up: map[string]bool{}, sessions: map[string][]*fakeSession{}}
	for _, a := range up {
		n.up[a] = true
	}
	return n
}
func (n *fakeNet) setUp(a string, v bool) { n.mu.Lock(); n.up[a] = v; n.mu.Unlock() }
func (n *fakeNet) open(a string) (tunnelSession, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if !n.up[a] {
		return nil, errors.New("down")
	}
	s := &fakeSession{addr: a, done: make(chan struct{}), srv: n}
	n.sessions[a] = append(n.sessions[a], s)
	n.events = append(n.events, "up:"+a)
	return s, nil
}
func (n *fakeNet) alive(a string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.up[a]
}

// targets — цели движка поверх фейковой сети (по одной на адрес).
func (n *fakeNet) targets(addrs ...string) []tunnelTarget {
	var ts []tunnelTarget
	for _, a := range addrs {
		a := a
		ts = append(ts, tunnelTarget{
			label: a, addr: a,
			open:  func() (tunnelSession, error) { return n.open(a) },
			probe: func() bool { return n.alive(a) },
		})
	}
	return ts
}

// active — адреса, где сейчас есть живая (не закрытая, не убитая) сессия.
func (n *fakeNet) active() map[string]int {
	n.mu.Lock()
	defer n.mu.Unlock()
	res := map[string]int{}
	for a, ss := range n.sessions {
		for _, s := range ss {
			select {
			case <-s.done:
			default:
				res[a]++
			}
		}
	}
	return res
}
func (n *fakeNet) last(a string) *fakeSession {
	n.mu.Lock()
	defer n.mu.Unlock()
	ss := n.sessions[a]
	if len(ss) == 0 {
		return nil
	}
	return ss[len(ss)-1]
}

func newEngine() *tunnelEngine {
	return &tunnelEngine{
		tm:   engineTimings{retryDelay: 20 * time.Millisecond, reconnectWait: 5 * time.Millisecond, probeInterval: 10 * time.Millisecond},
		logf: func(string, ...any) {},
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("не дождались: %s", what)
}

func only(n *fakeNet, addr string) func() bool {
	return func() bool {
		a := n.active()
		return len(a) == 1 && a[addr] == 1
	}
}

// ── тесты ────────────────────────────────────────────────────────────────

func TestFailoverStartsAtPrimaryAndRotatesOnDrop(t *testing.T) {
	n := newFakeNet("A", "B", "C")
	e := newEngine()
	stop := make(chan struct{})
	defer close(stop)
	go e.runPriority(stop, n.targets("A", "B", "C"), false)

	waitFor(t, "подключился к A", only(n, "A"))
	n.last("A").kill()
	waitFor(t, "после обрыва A — на B (следующий), только один", only(n, "B"))
	n.last("B").kill()
	waitFor(t, "после обрыва B — на C", only(n, "C"))
	n.last("C").kill()
	waitFor(t, "после обрыва C по кругу — снова на A", only(n, "A"))
}

func TestFailoverSkipsDeadServersAndStaysOnBackup(t *testing.T) {
	n := newFakeNet("B", "C") // A лежит
	e := newEngine()
	stop := make(chan struct{})
	defer close(stop)
	go e.runPriority(stop, n.targets("A", "B", "C"), false)

	waitFor(t, "A лежит — подключился к B", only(n, "B"))
	// A поднялся — failover НЕ возвращается на него сам
	n.setUp("A", true)
	time.Sleep(150 * time.Millisecond)
	if !only(n, "B")() {
		t.Fatalf("failover не должен возвращаться на A: %v", n.active())
	}
}

func TestFailoverAllDownThenRecovers(t *testing.T) {
	n := newFakeNet() // все лежат
	e := newEngine()
	stop := make(chan struct{})
	defer close(stop)
	go e.runPriority(stop, n.targets("A", "B"), false)

	time.Sleep(80 * time.Millisecond)
	if len(n.active()) != 0 {
		t.Fatal("не должно быть сессий")
	}
	n.setUp("B", true)
	waitFor(t, "B поднялся — подключился", only(n, "B"))
}

func TestPrimaryReturnsToMainMakeBeforeBreak(t *testing.T) {
	n := newFakeNet("B") // основной A лежит
	e := newEngine()
	stop := make(chan struct{})
	defer close(stop)
	go e.runPriority(stop, n.targets("A", "B"), true)

	waitFor(t, "подключился к резервному B", only(n, "B"))
	bSess := n.last("B")

	n.setUp("A", true) // основной восстановился
	waitFor(t, "вернулся на A", only(n, "A"))

	// резервный закрыт ПОСЛЕ того, как A уже был поднят (make-before-break)
	n.mu.Lock()
	ev := append([]string(nil), n.events...)
	n.mu.Unlock()
	if len(ev) < 2 || ev[len(ev)-1] != "up:A" {
		t.Fatalf("ожидался up:A последним событием, есть %v", ev)
	}
	if !bSess.closed {
		t.Fatal("резервная сессия должна быть закрыта")
	}
}

func TestPrimaryNeedsTwoStableProbes(t *testing.T) {
	n := newFakeNet("B")
	flaky := 0
	e := newEngine()
	ts := n.targets("A", "B")
	ts[0].probe = func() bool { // чередование ok/fail — не стабильно
		flaky++
		n.setUp("A", flaky%2 == 0)
		return n.alive("A")
	}
	stop := make(chan struct{})
	defer close(stop)
	go e.runPriority(stop, ts, true)

	waitFor(t, "на B", only(n, "B"))
	time.Sleep(150 * time.Millisecond)
	if !only(n, "B")() {
		t.Fatalf("моргающий основной не должен перетягивать туннель: %v", n.active())
	}
}

func TestPrimaryDropOnBackupTriesMainFirst(t *testing.T) {
	n := newFakeNet("B", "C")
	e := newEngine()
	stop := make(chan struct{})
	defer close(stop)
	go e.runPriority(stop, n.targets("A", "B", "C"), true)

	waitFor(t, "на B", only(n, "B"))
	n.setUp("A", true)
	n.last("B").kill() // обрыв резервного: сначала пробуем основной A
	waitFor(t, "на A", only(n, "A"))
}

func TestAllModeKeepsEveryServerAndReconnects(t *testing.T) {
	n := newFakeNet("A", "B")
	e := newEngine()
	stop := make(chan struct{})
	defer close(stop)
	for _, tg := range n.targets("A", "B") {
		go e.runAll(stop, tg)
	}
	waitFor(t, "оба подключены", func() bool { a := n.active(); return a["A"] == 1 && a["B"] == 1 })
	n.last("A").kill()
	waitFor(t, "A переподключился, B не тронут", func() bool {
		a := n.active()
		return a["A"] == 1 && a["B"] == 1
	})
}

func TestAllModeRetriesDownServer(t *testing.T) {
	n := newFakeNet("A")
	e := newEngine()
	stop := make(chan struct{})
	defer close(stop)
	for _, tg := range n.targets("A", "B") {
		go e.runAll(stop, tg)
	}
	waitFor(t, "A подключён", func() bool { return n.active()["A"] == 1 })
	n.setUp("B", true)
	waitFor(t, "B подхвачен позже", func() bool { return n.active()["B"] == 1 })
}

func TestStopClosesSession(t *testing.T) {
	n := newFakeNet("A")
	e := newEngine()
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { e.runPriority(stop, n.targets("A"), true); close(done) }()
	waitFor(t, "на A", only(n, "A"))
	close(stop)
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("runPriority не завершился по stop")
	}
	if len(n.active()) != 0 {
		t.Fatal("сессия должна быть закрыта")
	}
}

func TestListServersAndMode(t *testing.T) {
	s := listServers("main.example", 2200, "kcp", []frpsServerCfg{
		{Addr: "b.example", Token: "tb"},
		{Addr: ""}, // пропускается
		{Name: "c", Addr: "c.example", Port: 443, Protocol: "QUIC"},
		{Addr: "d.example", Protocol: "мусор"},
	})
	if len(s) != 4 || s[0].protocol != protoKCP || s[1].protocol != protoSSH || s[1].port != 2200 || s[1].token != "tb" ||
		s[2].port != 443 || s[2].protocol != protoQUIC || s[3].protocol != protoSSH {
		t.Fatalf("неожиданный список: %+v", s)
	}
	if normalizeServerMode("", false) != serverModeAll || normalizeServerMode("", true) != serverModeFailover ||
		normalizeServerMode("PRIMARY", true) != serverModePrimary || normalizeServerMode("мусор", true) != serverModeFailover {
		t.Fatal("normalizeServerMode")
	}
	if isUDPProtocol(protoTCP) || !isUDPProtocol(protoKCP) || !isUDPProtocol(protoQUIC) || isUDPProtocol(protoWSS) {
		t.Fatal("isUDPProtocol")
	}
}

func TestExtraServersTomlParsing(t *testing.T) {
	const doc = `
serverAddr = "main.example"
serverPort = 2200
serverMode = "primary"
serverProtocol = "kcp"
primaryCheckSeconds = 45

[[servers]]
name = "vps-b"
addr = "b.example"
port = 443
token = "tb"
protocol = "quic"

[[servers]]
addr = "c.example"
`
	var e winsshExtra
	if err := toml.Unmarshal([]byte(doc), &e); err != nil {
		t.Fatal(err)
	}
	if e.ServerMode != "primary" || e.ServerProtocol != "kcp" || e.PrimaryCheckSeconds != 45 || len(e.Servers) != 2 {
		t.Fatalf("разбор: %+v", e)
	}
	if e.Servers[0].Name != "vps-b" || e.Servers[0].Port != 443 || e.Servers[0].Token != "tb" || e.Servers[0].Protocol != "quic" || e.Servers[1].Addr != "c.example" {
		t.Fatalf("серверы: %+v", e.Servers)
	}
}
