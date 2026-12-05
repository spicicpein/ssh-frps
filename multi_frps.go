package main

import (
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/gofrp/tiny-frpc/pkg/config"
	v1 "github.com/gofrp/tiny-frpc/pkg/config/v1"
)

// ═══════════════════════════════════════════════════════════════════════
//  Несколько frps. Три режима (serverMode в frpc.toml):
//
//   all      — подключаемся ко ВСЕМ серверам сразу, каждый держится независимо;
//   failover — по списку приоритетов (основной, затем [[servers]] по порядку)
//              держим РОВНО ОДНО подключение. При обрыве идём к следующему по
//              кругу и остаёмся на нём, пока он жив. После перезапуска
//              программы начинаем с самого приоритетного;
//   primary  — как failover, но пока мы на резервном, раз в
//              primaryCheckSeconds проверяем основной; когда он стабильно
//              (2 проверки подряд) отвечает — поднимаем туннель к нему и
//              только потом закрываем резервный (без разрыва).
//
//  Каждый сервер подключается своим транспортом (protocol): ssh (SSH-шлюз
//  frps, по умолчанию), tcp, kcp, quic, websocket, wss (нативный протокол
//  frp) — см. native.go. Способ дозвона (direct/proxy/auto, connectProxy)
//  общий и применяется к каждому серверу (UDP-транспорты — только напрямую).
//
//  Сервер = одна «сессия»: все прокси из [[proxies]] регистрируются на нём
//  сразу, и обрыв любого из них считается обрывом сервера.
// ═══════════════════════════════════════════════════════════════════════

const (
	serverModeAll      = "all"
	serverModeFailover = "failover"
	serverModePrimary  = "primary"
)

// frpsServerCfg — резервный frps из секции [[servers]] frpc.toml. Основной
// сервер по-прежнему задаётся serverAddr/serverPort/auth.token (+ serverProtocol).
type frpsServerCfg struct {
	Name     string `toml:"name"`     // необязательно, для логов
	Addr     string `toml:"addr"`     // IP или домен
	Port     int    `toml:"port"`     // порт; 0 = как у основного
	Token    string `toml:"token"`    // auth.token; пусто = как у основного
	Protocol string `toml:"protocol"` // ssh|tcp|kcp|quic|websocket|wss; пусто = ssh
}

// tunnelSession — установленный и работающий туннель (все прокси сервера).
type tunnelSession interface {
	Done() <-chan struct{} // закрывается, когда туннель умер
	Close()
}

// tunnelTarget — один frps (со всеми прокси) и способы работы с ним.
type tunnelTarget struct {
	label string
	addr  string                        // host:port, для сводки в логе
	open  func() (tunnelSession, error) // подключиться и вернуть работающую сессию
	probe func() bool                   // «сервер жив?» без регистрации прокси
}

type engineTimings struct {
	retryDelay    time.Duration // пауза, когда не удалось ни с одним сервером
	reconnectWait time.Duration // пауза перед переподключением в режиме all
	probeInterval time.Duration // как часто проверять основной (режим primary)
}

type tunnelEngine struct {
	tm   engineTimings
	logf func(format string, args ...any)
}

func sleepOrStop(stop <-chan struct{}, d time.Duration) bool {
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-stop:
		return false
	case <-tm.C:
		return true
	}
}

// runAll — режим all для ОДНОГО сервера: держим туннель вечно, при обрыве
// переподключаемся.
func (e *tunnelEngine) runAll(stop <-chan struct{}, t tunnelTarget) {
	for {
		select {
		case <-stop:
			return
		default:
		}
		sess, err := t.open()
		if err != nil {
			e.logf("%s: не удалось подключиться: %v; повтор через %s", t.label, err, e.tm.retryDelay)
			if !sleepOrStop(stop, e.tm.retryDelay) {
				return
			}
			continue
		}
		e.logf("%s: подключён", t.label)
		select {
		case <-stop:
			sess.Close()
			return
		case <-sess.Done():
			e.logf("%s: соединение оборвалось, переподключаюсь", t.label)
			sess.Close()
		}
		if !sleepOrStop(stop, e.tm.reconnectWait) {
			return
		}
	}
}

// runPriority — режимы failover (back=false) и primary (back=true):
// targets[0] — основной сервер, дальше резервные по приоритету.
func (e *tunnelEngine) runPriority(stop <-chan struct{}, targets []tunnelTarget, back bool) {
	n := len(targets)
	cur, fails := 0, 0
	for {
		select {
		case <-stop:
			return
		default:
		}
		sess, err := targets[cur].open()
		if err != nil {
			e.logf("%s: не удалось подключиться: %v", targets[cur].label, err)
			cur = (cur + 1) % n
			fails++
			if fails >= n { // обошли все — пауза, чтобы не молотить в цикле
				fails = 0
				e.logf("ни один из %d серверов не отвечает; повтор через %s", n, e.tm.retryDelay)
				if !sleepOrStop(stop, e.tm.retryDelay) {
					return
				}
			}
			continue
		}
		fails = 0
		e.logf("%s: подключён", targets[cur].label)

		okStreak := 0
		var tick <-chan time.Time
		var ticker *time.Ticker
		if back && cur != 0 {
			ticker = time.NewTicker(e.tm.probeInterval)
			tick = ticker.C
		}
	hold:
		for {
			select {
			case <-stop:
				if ticker != nil {
					ticker.Stop()
				}
				sess.Close()
				return
			case <-sess.Done():
				e.logf("%s: соединение оборвалось", targets[cur].label)
				sess.Close()
				if back {
					cur = 0 // primary: сначала всегда пробуем основной
				} else {
					cur = (cur + 1) % n // failover: следующий по кругу
				}
				break hold
			case <-tick:
				if !targets[0].probe() {
					okStreak = 0
					continue
				}
				okStreak++
				if okStreak < 2 {
					continue
				}
				// Основной стабильно жив: сначала поднимаем туннель к нему,
				// потом закрываем резервный — доступ не прерывается.
				ns, err := targets[0].open()
				if err != nil {
					e.logf("%s: основной ответил на проверку, но туннель не поднялся: %v", targets[0].label, err)
					okStreak = 0
					continue
				}
				e.logf("%s: основной сервер восстановился — возвращаюсь на него", targets[0].label)
				sess.Close()
				sess = ns
				cur = 0
				ticker.Stop()
				ticker, tick = nil, nil
				okStreak = 0
			}
		}
		if ticker != nil {
			ticker.Stop()
		}
	}
}

// ── SSH-шлюз frps (protocol = ssh) ─────────────────────────────────────────

// multiSession объединяет несколько туннелей (по одному на прокси) в одну
// сессию: умер любой — умерла вся (закрываем остальные, сервер будет
// переподключён целиком).
type multiSession struct {
	subs []tunnelSession
	done chan struct{}
	once sync.Once
}

func newMultiSession(subs []tunnelSession) *multiSession {
	m := &multiSession{subs: subs, done: make(chan struct{})}
	for _, s := range subs {
		s := s
		go func() {
			select {
			case <-s.Done():
				m.Close()
			case <-m.done:
			}
		}()
	}
	return m
}

func (m *multiSession) Done() <-chan struct{} { return m.done }
func (m *multiSession) Close() {
	m.once.Do(func() {
		for _, s := range m.subs {
			s.Close()
		}
		close(m.done)
	})
}

// establishSSHServer поднимает туннели ко всем прокси сервера через шлюз.
func establishSSHServer(label string, params []config.GoSSHParam, chain []namedDialer) (tunnelSession, error) {
	if len(params) == 0 {
		return nil, fmt.Errorf("в конфиге нет прокси ([[proxies]])")
	}
	var subs []tunnelSession
	for _, p := range params {
		sub, err := establishViaChain(tunnelTarget{label: fmt.Sprintf("%s [%s]", label, p.LocalAddr)}, p, chain)
		if err != nil {
			for _, s := range subs {
				s.Close()
			}
			return nil, err
		}
		subs = append(subs, sub)
	}
	return newMultiSession(subs), nil
}

// establishViaChain пробует способы подключения из chain по очереди; успех —
// когда туннель зарегистрирован на frps и уже обслуживает соединения.
func establishViaChain(t tunnelTarget, p config.GoSSHParam, chain []namedDialer) (tunnelSession, error) {
	var errs []string
	for _, d := range chain {
		tc, err := newSSHTunnelClient(p.LocalAddr, p.ServerAddr, p.SSHExtraCmd, d.dial)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", d.name, err))
			continue
		}
		log.Printf("%s: пробую через %s...", t.label, d.name)
		if err := tc.Connect(); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", d.name, err))
			continue
		}
		go func() {
			if err := tc.Serve(); err != nil {
				log.Printf("%s: туннель остановлен: %v", t.label, err)
			}
		}()
		return tc, nil
	}
	return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
}

// probeSSHServer — «жив ли frps»: настоящий SSH-хендшейк с нашим ключом, без
// регистрации прокси. Достаточно одного рабочего способа из chain.
func probeSSHServer(serverAddr string, chain []namedDialer) bool {
	auth, err := clientAuthMethod()
	if err != nil {
		return false
	}
	for _, d := range chain {
		conn, err := d.dial(serverAddr)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		c, chans, reqs, err := ssh.NewClientConn(conn, serverAddr, &ssh.ClientConfig{
			User:            "v0",
			Auth:            []ssh.AuthMethod{auth},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		})
		if err != nil {
			conn.Close()
			continue
		}
		cl := ssh.NewClient(c, chans, reqs)
		cl.Close()
		return true
	}
	return false
}

// cachedProbe — результат проверки кэшируется на ttl.
func cachedProbe(fn func() bool, ttl time.Duration) func() bool {
	var mu sync.Mutex
	var last time.Time
	var res bool
	return func() bool {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(last) < ttl {
			return res
		}
		res = fn()
		last = time.Now()
		return res
	}
}

// ── Сборка списка серверов из конфига и запуск ────────────────────────────

type frpsServer struct {
	label    string
	host     string
	port     int
	token    string // "" = как у основного
	protocol string // ssh|tcp|kcp|quic|websocket|wss
}

func normalizeServerMode(m string, hasExtra bool) string {
	switch strings.ToLower(strings.TrimSpace(m)) {
	case serverModeAll:
		return serverModeAll
	case serverModeFailover:
		return serverModeFailover
	case serverModePrimary:
		return serverModePrimary
	case "":
		if hasExtra {
			return serverModeFailover
		}
		return serverModeAll // один сервер: поведение как раньше
	default:
		log.Printf("serverMode: неизвестное значение %q (ожидается all/failover/primary), использую failover", m)
		return serverModeFailover
	}
}

// listServers: основной (из serverAddr/serverPort/serverProtocol) + резервные
// из [[servers]].
func listServers(mainHost string, mainPort int, mainProtocol string, extra []frpsServerCfg) []frpsServer {
	mp := normalizeProtocol(mainProtocol, "serverProtocol")
	res := []frpsServer{{
		label: fmt.Sprintf("frps#1 %s %s", mp, net.JoinHostPort(mainHost, fmt.Sprint(mainPort))),
		host:  mainHost, port: mainPort, protocol: mp,
	}}
	for i, s := range extra {
		if strings.TrimSpace(s.Addr) == "" {
			log.Printf("[[servers]] #%d: не указан addr — пропускаю", i+1)
			continue
		}
		port := s.Port
		if port == 0 {
			port = mainPort
		}
		proto := normalizeProtocol(s.Protocol, fmt.Sprintf("[[servers]] #%d", i+1))
		name := fmt.Sprintf("frps#%d", len(res)+1)
		if s.Name != "" {
			name += " " + s.Name
		}
		res = append(res, frpsServer{
			label: fmt.Sprintf("%s %s %s", name, proto, net.JoinHostPort(s.Addr, fmt.Sprint(port))),
			host:  s.Addr, port: port, token: s.Token, protocol: proto,
		})
	}
	return res
}

// tunnelEnv — всё, что нужно для подключения к любому из серверов.
type tunnelEnv struct {
	cfg         *v1.ClientCommonConfig
	proxyCfgs   []v1.ProxyConfigurer
	visitorCfgs []v1.VisitorConfigurer
	nativeLoad  nativeLoader
	chain       []namedDialer
	probeTTL    time.Duration
}

// buildTargets: по одному target на сервер; прокси из конфига регистрируются
// на каждом frps.
func buildTargets(env *tunnelEnv, servers []frpsServer) []tunnelTarget {
	var res []tunnelTarget
	for _, s := range servers {
		s := s
		addr := net.JoinHostPort(s.host, fmt.Sprint(s.port))
		t := tunnelTarget{label: s.label, addr: addr}
		if s.protocol == protoSSH {
			c := *env.cfg
			c.ServerAddr, c.ServerPort = s.host, s.port
			if s.token != "" {
				c.Auth.Token = s.token
				if c.Auth.Method == "" {
					c.Auth.Method = v1.AuthMethodToken
				}
			}
			params := config.ParseFRPCConfigToGoSSHParam(&c, env.proxyCfgs, env.visitorCfgs)
			t.open = func() (tunnelSession, error) { return establishSSHServer(s.label, params, env.chain) }
			t.probe = cachedProbe(func() bool { return probeSSHServer(addr, env.chain) }, env.probeTTL)
		} else {
			t.open = func() (tunnelSession, error) { return establishNative(env.nativeLoad, s, env.chain) }
			t.probe = cachedProbe(func() bool { return probeNative(env.nativeLoad, s, env.chain) }, env.probeTTL)
		}
		res = append(res, t)
	}
	return res
}

// startTunnels запускает туннели в выбранном режиме; возвращает сразу.
func startTunnels(targets []tunnelTarget, mode string, probeSeconds int) {
	e := &tunnelEngine{
		tm: engineTimings{
			retryDelay:    10 * time.Second,
			reconnectWait: 2 * time.Second,
			probeInterval: time.Duration(probeSeconds) * time.Second,
		},
		logf: log.Printf,
	}
	stop := make(chan struct{}) // не закрывается: туннели живут до конца процесса
	log.Printf("серверы frps: режим %q, приоритет: %s", mode, targetsSummary(targets))
	if mode == serverModeAll {
		for _, t := range targets {
			go e.runAll(stop, t)
		}
		return
	}
	go e.runPriority(stop, targets, mode == serverModePrimary)
}

func targetsSummary(targets []tunnelTarget) string {
	var names []string
	for _, t := range targets {
		names = append(names, t.addr)
	}
	return strings.Join(names, " → ")
}
