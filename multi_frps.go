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
//  Способ дозвона до КАЖДОГО frps (direct/proxy/auto, connectProxy) общий
//  и применяется к каждому серверу (см. buildDialerChain в tunnel.go).
// ═══════════════════════════════════════════════════════════════════════

const (
	serverModeAll      = "all"
	serverModeFailover = "failover"
	serverModePrimary  = "primary"
)

// frpsServerCfg — резервный frps из секции [[servers]] frpc.toml. Основной
// сервер по-прежнему задаётся serverAddr/serverPort/auth.token.
type frpsServerCfg struct {
	Name  string `toml:"name"`  // необязательно, для логов
	Addr  string `toml:"addr"`  // IP или домен
	Port  int    `toml:"port"`  // sshTunnelGateway.bindPort; 0 = как у основного
	Token string `toml:"token"` // auth.token; пусто = как у основного
}

// tunnelTarget — один туннель (один прокси) к одному конкретному frps.
type tunnelTarget struct {
	label string // человекочитаемо: "frps#2 vps2.example.com:2200"
	param config.GoSSHParam
}

// tunnelSession — установленный и работающий туннель.
type tunnelSession interface {
	Done() <-chan struct{} // закрывается, когда туннель умер
	Close()
}

type engineTimings struct {
	retryDelay    time.Duration // пауза, когда не удалось ни с одним сервером
	reconnectWait time.Duration // пауза перед переподключением в режиме all
	probeInterval time.Duration // как часто проверять основной (режим primary)
}

type tunnelEngine struct {
	establish func(t tunnelTarget) (tunnelSession, error)
	probe     func(t tunnelTarget) bool
	tm        engineTimings
	logf      func(format string, args ...any)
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

// runAll — режим all для ОДНОГО target: держим туннель вечно, при обрыве
// переподключаемся.
func (e *tunnelEngine) runAll(stop <-chan struct{}, t tunnelTarget) {
	for {
		select {
		case <-stop:
			return
		default:
		}
		sess, err := e.establish(t)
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
		}
		if !sleepOrStop(stop, e.tm.reconnectWait) {
			return
		}
	}
}

// runPriority — режимы failover (back=false) и primary (back=true) для ОДНОГО
// прокси: targets[0] — основной сервер, дальше резервные по приоритету.
func (e *tunnelEngine) runPriority(stop <-chan struct{}, targets []tunnelTarget, back bool) {
	n := len(targets)
	cur, fails := 0, 0
	for {
		select {
		case <-stop:
			return
		default:
		}
		sess, err := e.establish(targets[cur])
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
				if back {
					cur = 0 // primary: сначала всегда пробуем основной
				} else {
					cur = (cur + 1) % n // failover: следующий по кругу
				}
				break hold
			case <-tick:
				if !e.probe(targets[0]) {
					okStreak = 0
					continue
				}
				okStreak++
				if okStreak < 2 {
					continue
				}
				// Основной стабильно жив: сначала поднимаем туннель к нему,
				// потом закрываем резервный — доступ не прерывается.
				ns, err := e.establish(targets[0])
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

// ── Реальные establish/probe поверх chain (direct/proxy/auto) ─────────────

// establishViaChain пробует способы подключения из chain по очереди; успех —
// когда туннель зарегистрирован на frps и уже обслуживает соединения.
func establishViaChain(t tunnelTarget, chain []namedDialer) (tunnelSession, error) {
	var errs []string
	for _, d := range chain {
		tc, err := newSSHTunnelClient(t.param.LocalAddr, t.param.ServerAddr, t.param.SSHExtraCmd, d.dial)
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

// probeViaChain — «жив ли frps»: настоящий SSH-хендшейк с нашим ключом, без
// регистрации прокси. Достаточно одного рабочего способа из chain.
func probeViaChain(t tunnelTarget, chain []namedDialer) bool {
	auth, err := clientAuthMethod()
	if err != nil {
		return false
	}
	for _, d := range chain {
		conn, err := d.dial(t.param.ServerAddr)
		if err != nil {
			continue
		}
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		c, chans, reqs, err := ssh.NewClientConn(conn, t.param.ServerAddr, &ssh.ClientConfig{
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

// cachedProbe — одна проверка основного на все прокси сразу (иначе каждый из
// N прокси ходил бы на сервер со своей проверкой).
func cachedProbe(fn func(tunnelTarget) bool, ttl time.Duration) func(tunnelTarget) bool {
	var mu sync.Mutex
	var last time.Time
	var res bool
	return func(t tunnelTarget) bool {
		mu.Lock()
		defer mu.Unlock()
		if time.Since(last) < ttl {
			return res
		}
		res = fn(t)
		last = time.Now()
		return res
	}
}

// ── Сборка списка серверов из конфига и запуск ────────────────────────────

type frpsServer struct {
	label string
	host  string
	port  int
	token string // "" = как у основного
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

// listServers: основной (из serverAddr/serverPort) + резервные из [[servers]].
func listServers(mainHost string, mainPort int, extra []frpsServerCfg) []frpsServer {
	res := []frpsServer{{label: fmt.Sprintf("frps#1 %s", net.JoinHostPort(mainHost, fmt.Sprint(mainPort))), host: mainHost, port: mainPort}}
	for i, s := range extra {
		if strings.TrimSpace(s.Addr) == "" {
			log.Printf("[[servers]] #%d: не указан addr — пропускаю", i+1)
			continue
		}
		port := s.Port
		if port == 0 {
			port = mainPort
		}
		name := fmt.Sprintf("frps#%d", len(res)+1)
		if s.Name != "" {
			name += " " + s.Name
		}
		res = append(res, frpsServer{
			label: fmt.Sprintf("%s %s", name, net.JoinHostPort(s.Addr, fmt.Sprint(port))),
			host:  s.Addr, port: port, token: s.Token,
		})
	}
	return res
}

// buildTargets: для каждого прокси из конфига — по одному target на каждый
// сервер (одни и те же прокси/remotePort регистрируются на каждом frps).
func buildTargets(cfg *v1.ClientCommonConfig, proxyCfgs []v1.ProxyConfigurer, visitorCfgs []v1.VisitorConfigurer, servers []frpsServer) [][]tunnelTarget {
	var perProxy [][]tunnelTarget
	for si, s := range servers {
		c := *cfg
		c.ServerAddr, c.ServerPort = s.host, s.port
		if s.token != "" {
			c.Auth.Token = s.token
			if c.Auth.Method == "" {
				c.Auth.Method = v1.AuthMethodToken
			}
		}
		params := config.ParseFRPCConfigToGoSSHParam(&c, proxyCfgs, visitorCfgs)
		for pi, p := range params {
			if si == 0 {
				perProxy = append(perProxy, nil)
			}
			perProxy[pi] = append(perProxy[pi], tunnelTarget{label: fmt.Sprintf("%s [%s]", s.label, p.LocalAddr), param: p})
		}
	}
	return perProxy
}

// startTunnels запускает все туннели в выбранном режиме; возвращает сразу.
func startTunnels(perProxy [][]tunnelTarget, mode string, chain []namedDialer, probeSeconds int) {
	if probeSeconds <= 0 {
		probeSeconds = 30
	}
	e := &tunnelEngine{
		establish: func(t tunnelTarget) (tunnelSession, error) { return establishViaChain(t, chain) },
		probe: cachedProbe(func(t tunnelTarget) bool { return probeViaChain(t, chain) },
			time.Duration(probeSeconds)*time.Second/2),
		tm: engineTimings{
			retryDelay:    10 * time.Second,
			reconnectWait: 2 * time.Second,
			probeInterval: time.Duration(probeSeconds) * time.Second,
		},
		logf: log.Printf,
	}
	stop := make(chan struct{}) // не закрывается: туннели живут до конца процесса
	log.Printf("серверы frps: режим %q, приоритет: %s", mode, targetsSummary(perProxy))
	for _, targets := range perProxy {
		targets := targets
		switch mode {
		case serverModeAll:
			for _, t := range targets {
				go e.runAll(stop, t)
			}
		default:
			go e.runPriority(stop, targets, mode == serverModePrimary)
		}
	}
}

func targetsSummary(perProxy [][]tunnelTarget) string {
	if len(perProxy) == 0 {
		return "(нет прокси)"
	}
	var names []string
	for _, t := range perProxy[0] {
		names = append(names, t.param.ServerAddr)
	}
	return strings.Join(names, " → ")
}
