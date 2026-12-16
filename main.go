package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gliderlabs/ssh"
	"github.com/gofrp/tiny-frpc/pkg/config"
	toml "github.com/pelletier/go-toml/v2"
)

// generateEd25519PEMKey создаёт новый ed25519-ключ и сохраняет его по указанному
// пути в формате PKCS8 PEM — это формат, который одинаково понимают и наш sshd
// (ssh.HostKeyFile), и клиент tiny-frpc (ssh.ParsePrivateKey), так что одна и
// та же функция годится для обоих ключей ниже.
func generateEd25519PEMKey(path string) error {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	block := &pem.Block{Type: "PRIVATE KEY", Bytes: der}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	return pem.Encode(f, block)
}

// ensureHostKey читает host_key, если файла нет — генерирует и сохраняет.
// Это НЕ ключ аутентификации клиента — это идентичность сервера, как TLS-сертификат
// у сайта. Генерируется сам, ты его никогда не трогаешь и не вводишь.
func ensureHostKey(path string) error {
	if _, err := os.Stat(path); err == nil {
		return nil // уже есть
	}
	return generateEd25519PEMKey(path)
}

// ensureClientKey проверяет ~/.ssh/id_rsa — тот самый путь, который tiny-frpc
// использует для авторизации перед frps (см. pkg/gssh: getDefaultPrivateKeyPath).
// Если файла нет — создаёт папку .ssh и генерирует ключ сам, без ssh-keygen
// и без отдельного шага руками. Раньше это было отдельной инструкцией/setup.bat,
// теперь программа делает это сама при первом запуске.
func ensureClientKey() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	sshDir := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(sshDir, 0700); err != nil {
		return err
	}
	path := filepath.Join(sshDir, "id_rsa")
	if _, err := os.Stat(path); err == nil {
		return nil // уже есть — ничего не трогаем
	}
	log.Println("id_rsa не найден, генерирую новый:", path)
	return generateEd25519PEMKey(path)
}

// winsshExtra — кастомное поле, которого нет в схеме tiny-frpc. Читаем его
// ОТДЕЛЬНЫМ парсером того же файла, поэтому строгую проверку (typo-catching)
// самих tiny-frpc-полей можно было бы и не трогать — но LoadClientConfig
// у нас всё равно вызывается с strict=false, см. main(), иначе tiny-frpc
// сам откажется грузить конфиг с "чужим" полем внутри.
// configFileName — имя файла конфига (просто basename, без пути), который
// используется во всей программе вместо хардкода "frpc.toml". Директория,
// где он лежит, становится рабочей директорией процесса (см. main()) — так
// host_key, id_rsa (для tiny-frpc) и сам конфиг всегда рядом друг с другом,
// даже если конфиг указан явно через -c/--config в другом месте.
var configFileName = "frpc.toml"

// shellStartDir — папка, в которую попадает пользователь сразу после входа
// по SSH (и откуда выполняются одиночные команды). Задаётся полем shellDir
// в frpc.toml, читается один раз в runApp() и используется в
// shell_windows_conpty.go / shell_windows_winpty.go. Пусто = дефолтное
// поведение cmd.exe (без явной рабочей директории).
var shellStartDir string

// parsedArgs — разобранные аргументы командной строки. Используются и при
// обычном/служебном запуске (актуален только Config), и при установке
// службы (-i/--install, плюс -k/-n/-d, см. service_windows.go).
type parsedArgs struct {
	Install   bool
	Uninstall bool
	Start     bool
	Stop      bool
	Config    string // -c/--config; пусто = дефолт "frpc.toml" рядом с exe
	RegKey    string // -k/--key; пусто = дефолт "frpwin"
	Name      string // -n/--name; пусто = дефолт "Frpwin"
	Desc      string // -d/--desc; пусто = дефолт "Windows frp"

	// Log — включает запись логов на диск (--log/-L). Без этого флага
	// winssh-tunnel.log и winssh-tunnel-boot.log НЕ создаются ни в одном
	// режиме запуска (консоль, служба, планировщик) — см. setupFileLogging
	// здесь и bootLog в bootlog_windows.go.
	Log bool

	// Параметры регистрации задачи в Планировщике заданий Windows —
	// запасной вариант, если регистрация как службы не работает.
	// См. scheduler_windows.go.
	Schedule     bool     // --schedule — зарегистрировать задачу
	Unschedule   bool     // --unschedule — удалить задачу
	TaskName     string   // --task-name; пусто = дефолт "winssh-tunnel"
	TaskDesc     string   // --task-desc/--task-description
	OnStart      bool     // --on-start — триггер "при старте системы"
	AtTimes      []string // --at-time HH:MM (можно указать несколько раз) — триггер "по времени", ежедневно
	RetryMinutes int      // --retry-minutes N — бесконечный перезапуск при падении, раз в N минут
}

// parseArgs — простой ручной разбор флагов: поддерживает и короткую, и
// длинную форму (-i/--install), без внешних зависимостей вроде "flag"
// пакета (там неудобно делать алиасы одного флага). Порядок аргументов не
// важен, все опциональны.
func parseArgs(args []string) parsedArgs {
	var p parsedArgs
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-i", "--install", "install":
			p.Install = true
		case "-u", "--uninstall", "uninstall":
			p.Uninstall = true
		case "start":
			p.Start = true
		case "stop":
			p.Stop = true
		case "-c", "--config":
			if i+1 < len(args) {
				i++
				p.Config = args[i]
			}
		case "-k", "--key":
			if i+1 < len(args) {
				i++
				p.RegKey = args[i]
			}
		case "-n", "--name":
			if i+1 < len(args) {
				i++
				p.Name = args[i]
			}
		case "-d", "--desc", "--description":
			if i+1 < len(args) {
				i++
				p.Desc = args[i]
			}
		case "-L", "--log":
			p.Log = true
		case "--schedule", "--install-task":
			p.Schedule = true
		case "--unschedule", "--uninstall-task":
			p.Unschedule = true
		case "--task-name":
			if i+1 < len(args) {
				i++
				p.TaskName = args[i]
			}
		case "--task-desc", "--task-description":
			if i+1 < len(args) {
				i++
				p.TaskDesc = args[i]
			}
		case "--on-start":
			p.OnStart = true
		case "--at-time":
			if i+1 < len(args) {
				i++
				p.AtTimes = append(p.AtTimes, args[i])
			}
		case "--retry-minutes":
			if i+1 < len(args) {
				i++
				if n, err := strconv.Atoi(args[i]); err == nil && n > 0 {
					p.RetryMinutes = n
				}
			}
		}
	}
	return p
}

// serviceCommandArgs возвращает аргументы, записываемые в ImagePath службы
// (и Arguments задачи Планировщика — см. scheduler_windows.go). Имя службы
// не передаём как -k: новый процесс службы находит собственное имя по PID
// через SCM. Это также не ломает старые службы, которые уже хранят -k.
// enableLog=true дописывает --log, чтобы зарегистрированный запуск сохранял
// выбор пользователя насчёт логирования на диск.
func serviceCommandArgs(configPath string, enableLog bool) []string {
	args := []string{"-c", configPath}
	if enableLog {
		args = append(args, "--log")
	}
	return args
}

var winEnvVarPattern = regexp.MustCompile(`%([^%]+)%`)

// expandWinEnv раскрывает переменные окружения в стиле cmd.exe —
// %USERPROFILE%, %SystemDrive%, %HOMEPATH% и так далее, включая
// "склеенные" без разделителя: %SystemDrive%%HOMEPATH%. Нужна потому,
// что такую подстановку обычно делает САМ cmd.exe при вводе команды, а
// пути из frpc.toml (обычный текстовый файл) или сохранённые в реестре
// аргументы службы никто автоматически не раскрывает — это наша работа.
// Если переменная не существует — оставляем %ИМЯ% как есть, так же ведёт
// себя и сам cmd.exe.
func expandWinEnv(s string) string {
	return winEnvVarPattern.ReplaceAllStringFunc(s, func(m string) string {
		name := m[1 : len(m)-1]
		if v, ok := os.LookupEnv(name); ok {
			return v
		}
		if v, ok := fallbackHomeEnv(name); ok {
			return v
		}
		log.Printf("переменная окружения %%%s%% не определена в окружении процесса — оставляю как есть", name)
		return m
	})
}

// fallbackHomeEnv восстанавливает USERPROFILE/HOMEDRIVE/HOMEPATH, если их нет
// в окружении процесса. Эти переменные выставляет Windows при интерактивном
// входе; у процесса, запущенного как служба, от SYSTEM или из планировщика,
// HOMEDRIVE/HOMEPATH обычно отсутствуют (а иногда и USERPROFILE). Берём
// профиль учётной записи, под которой работает программа, напрямую из ОС.
func fallbackHomeEnv(name string) (string, bool) {
	home := ""
	if u, err := user.Current(); err == nil {
		home = u.HomeDir
	}
	if home == "" {
		if h, err := os.UserHomeDir(); err == nil {
			home = h
		}
	}
	if home == "" {
		return "", false
	}
	vol := filepath.VolumeName(home)
	switch strings.ToUpper(name) {
	case "USERPROFILE":
		return home, true
	case "HOMEDRIVE":
		if vol != "" {
			return vol, true
		}
	case "HOMEPATH":
		return strings.TrimPrefix(home, vol), true
	}
	return "", false
}

// connectProxyCfg — один прокси-сервер (SOCKS5 или HTTP) для подключения
// к frps. Задаётся секцией [[connectProxy]] в frpc.toml.
type connectProxyCfg struct {
	Type string `toml:"type"` // "socks5" или "http"
	Addr string `toml:"addr"` // host:port самого прокси-сервера
	Auth bool   `toml:"auth"` // true — прокси требует логин/пароль
	User string `toml:"user"`
	Pass string `toml:"pass"`
}

type winsshExtra struct {
	Password string `toml:"winsshPassword"`
	// ShellDir — папка, в которую попадает пользователь сразу после входа
	// по SSH (и откуда выполняются одиночные команды "ssh host команда").
	// Пусто = поведение по умолчанию (обычно это папка самой программы,
	// так исторически ведёт себя cmd.exe без явно указанной директории).
	ShellDir string `toml:"shellDir"`
	// ConnectMode — как подключаться к frps: "direct" (по умолчанию,
	// напрямую, как раньше), "proxy" (только через connectProxy, по
	// очереди), "auto" (сначала напрямую, при неудаче — через
	// connectProxy по очереди). См. buildDialerChain в tunnel.go.
	ConnectMode  string            `toml:"connectMode"`
	ConnectProxy []connectProxyCfg `toml:"connectProxy"`

	// Несколько frps (см. multi_frps.go). Основной сервер — serverAddr/
	// serverPort/auth.token; здесь — резервные. ServerMode: "all" (все сразу),
	// "failover" (один, по кругу при обрыве), "primary" (как failover, но с
	// возвратом на основной).
	ServerMode          string          `toml:"serverMode"`
	ServerProtocol      string          `toml:"serverProtocol"` // ssh (по умолчанию) | tcp | kcp | quic | websocket | wss
	Servers             []frpsServerCfg `toml:"servers"`
	PrimaryCheckSeconds int             `toml:"primaryCheckSeconds"`

	// Egress: winssh-tunnel сам становится точкой выхода в интернет —
	// SOCKS5/HTTP и/или Shadowsocks сервер, доступный снаружи через
	// собственный [[proxies]] (флаги egressSocks/egressShadowsocks ниже).
	// См. egress.go.
	EgressSocksAuth bool   `toml:"egressSocksAuth"`
	EgressSocksUser string `toml:"egressSocksUser"`
	EgressSocksPass string `toml:"egressSocksPass"`

	// EgressShadowsocksMethod — один из: aes-256-gcm (по умолчанию,
	// обязателен), aes-128-gcm, chacha20-ietf-poly1305. Пусто = aes-256-gcm.
	EgressShadowsocksMethod   string `toml:"egressShadowsocksMethod"`
	EgressShadowsocksPassword string `toml:"egressShadowsocksPassword"`

	Proxies []struct {
		Name      string `toml:"name"`
		LocalPort int    `toml:"localPort"`
		// Winssh отмечает: "это тот самый прокси, чей localPort — это порт
		// встроенного sshd". Один явный флаг вместо двух чисел, которые
		// раньше нужно было вручную держать одинаковыми (sshdPort и
		// localPort по отдельности). Теперь единственный источник
		// правды — localPort у ЭТОГО прокси.
		Winssh bool `toml:"winssh"`
		// EgressSocks/EgressShadowsocks — та же идея, что и Winssh выше,
		// но для egress-серверов (см. комментарий над EgressSocksAuth).
		// Каждый — отдельный [[proxies]], на отдельном localPort/remotePort.
		EgressSocks       bool `toml:"egressSocks"`
		EgressShadowsocks bool `toml:"egressShadowsocks"`
	} `toml:"proxies"`
}

func loadWinsshExtra() (winsshExtra, error) {
	var e winsshExtra
	b, err := os.ReadFile(configFileName)
	if err != nil {
		return e, err
	}
	err = toml.Unmarshal(b, &e)
	return e, err
}

// loadPassword: 1) переменная окружения WINSSH_PASSWORD (если задана — главный приоритет),
// 2) поле winsshPassword прямо в frpc.toml (новый способ, "всё в одном файле"),
// 3) password.txt рядом с бинарником (старый способ, для обратной совместимости).
func loadPassword(e winsshExtra) (string, error) {
	if p := os.Getenv("WINSSH_PASSWORD"); p != "" {
		return p, nil
	}
	if e.Password != "" {
		return e.Password, nil
	}
	if b, err := os.ReadFile("password.txt"); err == nil {
		return strings.TrimSpace(string(b)), nil
	}
	return "", os.ErrNotExist
}

// sshdPort определяет порт встроенного sshd. Приоритет:
//  1. localPort у прокси, помеченного winssh = true — явный, надёжный способ,
//     без дублирования числа в двух местах конфига;
//  2. localPort у прокси, чьё имя содержит "winssh" (без учёта регистра) —
//     старое поведение для обратной совместимости со старыми конфигами;
//  3. 2222 — дефолт, если вообще ничего не нашли.
func sshdPort(e winsshExtra) int {
	for _, p := range e.Proxies {
		if p.Winssh && p.LocalPort != 0 {
			return p.LocalPort
		}
	}
	// Фолбэк по имени — только на случай СТАРЫХ конфигов без "winssh = true".
	// Точное совпадение имени "winssh" ИЛИ имя, заканчивающееся на "-winssh"
	// (например "winssh-tunnel-winssh"), но НЕ просто "содержит подстроку
	// winssh где-то внутри" — иначе "winssh-tunnel-rdp" тоже совпал бы
	// (оба имени начинаются с одного и того же префикса "winssh-tunnel-").
	for _, p := range e.Proxies {
		name := strings.ToLower(p.Name)
		if p.LocalPort != 0 && (name == "winssh" || strings.HasSuffix(name, "-winssh")) {
			return p.LocalPort
		}
	}
	return 2222
}

// egressSocksPort/egressShadowsocksPort — та же идея, что sshdPort выше,
// но для egress-серверов: ищут прокси с соответствующим флагом и
// возвращают его localPort. Возвращают 0, если такого прокси нет — это
// означает "этот egress-сервер не включён", в отличие от sshdPort, у
// которого всегда есть дефолт (sshd — обязательная часть программы,
// egress-серверы — опциональные).
func egressSocksPort(e winsshExtra) int {
	for _, p := range e.Proxies {
		if p.EgressSocks && p.LocalPort != 0 {
			return p.LocalPort
		}
	}
	return 0
}

func egressShadowsocksPort(e winsshExtra) int {
	for _, p := range e.Proxies {
		if p.EgressShadowsocks && p.LocalPort != 0 {
			return p.LocalPort
		}
	}
	return 0
}

// Троттлинг перебора паролей (и для встроенного sshd, и для egress-прокси).
//
// Ключ — только IP клиента, без порта. Раньше ключом была строка "ip:порт", а
// порт у каждого нового соединения свой, поэтому счётчик неудач никогда не
// накапливался и защита фактически не работала (плюс карта росла без границ).
//
// ВАЖНО: клиенты, пришедшие через frp, все выглядят как 127.0.0.1 (реальный
// адрес знает только frps), поэтому для них это ОДНА общая корзина: неудачи
// одного человека замедляют всех, пока кто-то не войдёт успешно. Основная
// защита от перебора из интернета — ограничение доступа к remotePort на
// фаерволе VDS (по IP офиса/сотрудников) и длинный пароль; троттлинг — вторая
// линия обороны.
type throttle struct {
	mu    sync.Mutex
	fails map[string]int
	slots chan struct{} // не более N проверок одновременно, иначе перебор параллелится
}

var (
	throttleStep     = 2 * time.Second // прибавка к задержке за каждую подряд неудачу
	throttleMaxDelay = 30 * time.Second
)

func newThrottle() *throttle {
	return &throttle{fails: make(map[string]int), slots: make(chan struct{}, 16)}
}

func throttleKey(remote string) string {
	if host, _, err := net.SplitHostPort(remote); err == nil {
		return host
	}
	return remote
}

// enter занимает слот проверки и выдерживает задержку, положенную за прежние
// неудачи. ok=false — слишком много проверок одновременно (похоже на
// параллельный перебор): такую попытку отклоняем сразу, без проверки пароля.
func (t *throttle) enter(remote string) (release func(), ok bool) {
	select {
	case t.slots <- struct{}{}:
	default:
		return nil, false
	}
	t.mu.Lock()
	n := t.fails[throttleKey(remote)]
	t.mu.Unlock()
	if n > 0 {
		d := time.Duration(n) * throttleStep
		if d > throttleMaxDelay {
			d = throttleMaxDelay
		}
		time.Sleep(d)
	}
	return func() { <-t.slots }, true
}

func (t *throttle) record(remote string, ok bool) {
	key := throttleKey(remote)
	t.mu.Lock()
	defer t.mu.Unlock()
	if ok {
		delete(t.fails, key)
		return
	}
	if len(t.fails) > 10000 { // не растём бесконечно под атакой с разных адресов
		t.fails = make(map[string]int)
	}
	t.fails[key]++
}

// runApp — вся боевая логика: встроенный sshd + tiny-frpc клиент. Раньше
// это было прямо в main(), но для поддержки Windows-службы нужно уметь
// запускать её либо в обычном консольном режиме, либо под управлением SCM
// (Service Control Manager) — см. service_windows.go / service_other.go.
func runApp() {
	// 1) встроенный SSH-сервер — сюда попадают снаружи через туннель
	if err := ensureHostKey("host_key"); err != nil {
		log.Fatal("host key error:", err)
	}

	extra, err := loadWinsshExtra()
	if err != nil {
		log.Fatalf("не могу прочитать %s: %v", configFileName, err)
	}
	shellStartDir = expandWinEnv(extra.ShellDir)
	password, err := loadPassword(extra)
	if err != nil {
		log.Fatal("не могу найти пароль — впиши winsshPassword в frpc.toml, задай WINSSH_PASSWORD или создай password.txt:", err)
	}
	port := sshdPort(extra)
	addr := fmt.Sprintf(":%d", port)

	th := newThrottle()

	go func() {
		srv := &ssh.Server{
			Addr:    addr,
			Handler: sessionHandler, // из shell_windows.go / shell_other.go
			SubsystemHandlers: map[string]ssh.SubsystemHandler{
				"sftp": sftpHandler, // из sftp.go
			},
			ConnCallback: func(ctx ssh.Context, conn net.Conn) net.Conn {
				log.Printf("raw tcp accept: remote=%s local=%s",
					conn.RemoteAddr(), conn.LocalAddr())
				return conn
			},
			PasswordHandler: func(ctx ssh.Context, pass string) bool {
				remote := ctx.RemoteAddr().String()
				release, allowed := th.enter(remote)
				if !allowed {
					log.Printf("auth: слишком много одновременных попыток входа (%s) — отклоняю", remote)
					return false
				}
				defer release()
				ok := subtle.ConstantTimeCompare([]byte(pass), []byte(password)) == 1
				th.record(remote, ok)
				// Пароли (ни настоящий, ни введённый) в лог не пишем.
				log.Printf("auth: user=%q ok=%v from=%s", ctx.User(), ok, remote)
				return ok
			},
		}
		if err := ssh.HostKeyFile("host_key")(srv); err != nil {
			log.Fatal("host key parse error:", err)
		}

		// ВАЖНО: слушаем 127.0.0.1 и [::1] ОТДЕЛЬНЫМИ listener'ами, а не одним
		// дефолтным ":2222". На Windows dual-stack сокет (один ":2222" на все
		// интерфейсы) иногда не отдаёт IPv4-соединения в Accept() корректно —
		// TCP-хендшейк на уровне ОС проходит, net.Dial() у вызывающего кода
		// репортует успех, но данные до нашего sshd не доходят и Accept()
		// никогда не срабатывает. tiny-frpc дозванивается именно на
		// 127.0.0.1, так что этот адрес должен слушаться ЯВНО, не через
		// авто-dual-stack ":порт".
		started := 0
		var wg sync.WaitGroup

		startedNets := map[string]bool{}

		tryServe := func(network, bindAddr string) {
			l, err := net.Listen(network, bindAddr)
			if err != nil {
				log.Printf("sshd: не слушаю на %s (%s): %v", bindAddr, network, err)
				return
			}
			started++
			startedNets[network] = true
			log.Printf("embedded sshd on %s (%s)", bindAddr, network)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := srv.Serve(l); err != nil {
					log.Printf("sshd: Serve(%s) завершился: %v", bindAddr, err)
				}
			}()
		}

		tryServe("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		tryServe("tcp6", fmt.Sprintf("[::1]:%d", port))

		if started > 0 && !startedNets["tcp4"] {
			// tiny-frpc дозванивается именно на 127.0.0.1 (IPv4) — если этот
			// listener не поднялся, туннель через frp работать НЕ будет,
			// даже если IPv6-listener поднялся и прямой localhost-тест
			// проходит. Это тот самый скрытый баг, который несколько раз
			// путал диагностику: "сервер вроде работает", а снаружи —
			// Permission denied от ЧУЖОГО процесса, который всё ещё
			// держит порт 2222.
			log.Printf("!!! ВНИМАНИЕ: IPv4 (127.0.0.1:%d) не поднялся, но IPv6 — да.", port)
			log.Printf("!!! Туннель через frp работать НЕ будет (tiny-frpc дозванивается")
			log.Printf("!!! именно на 127.0.0.1). Скорее всего порт %d занят другим", port)
			log.Printf("!!! процессом — возможно, старым зависшим winssh-tunnel.exe:")
			log.Printf("!!!   tasklist | findstr winssh-tunnel")
			log.Printf("!!!   netstat -ano | findstr :%d   (последняя колонка — PID)", port)
			log.Printf("!!!   taskkill /F /PID <номер>")
		}

		if started == 0 {
			// Ни один из адресов не занялся — порт занят или ещё какая-то
			// проблема с сокетом. Это не приводит к падению всей программы
			// (tiny-frpc ниже продолжит работать), но без ssh-доступа ты
			// останешься молча, если не заметишь эту строку.
			log.Printf("!!! ВНИМАНИЕ: sshd НЕ ЗАПУСТИЛСЯ вообще (порт %d)", port)
			log.Printf("!!! Порт %d уже занят другой программой (возможно, старым", port)
			log.Printf("!!! зависшим winssh-tunnel.exe — проверь: tasklist | findstr winssh-tunnel")
			log.Printf("!!! Кто держит порт: netstat -ano | findstr :%d  (последняя колонка — PID)", port)
			log.Printf("!!! Убить процесс: taskkill /F /PID <номер>")
			log.Printf("!!! Либо смени sshdPort в frpc.toml на свободный (и localPort")
			log.Printf("!!! у прокси \"winssh\" заодно) и перезапусти.")
		}
		wg.Wait()
	}()

	// 2) встроенный tiny-frpc клиент — дозванивается до frps по SSH Tunnel Gateway.
	// Ключ для этого (~/.ssh/id_rsa) генерируем сами, если его ещё нет —
	// раньше это было отдельным шагом (ssh-keygen руками или через setup.bat).
	if err := ensureClientKey(); err != nil {
		log.Fatal("client key error:", err)
	}

	// strict=false: иначе tiny-frpc откажется грузить файл из-за нашего же
	// собственного поля winsshPassword, которого нет в его схеме.
	cfg, proxyCfgs, visitorCfgs, _, err := config.LoadClientConfig(configFileName, false)
	if err != nil {
		log.Fatal("load config error:", err)
	}

	params := config.ParseFRPCConfigToGoSSHParam(cfg, proxyCfgs, visitorCfgs)
	log.Printf("proxies to register: %d\n", len(params))

	dialChain := buildDialerChain(extra)

	servers := listServers(cfg.ServerAddr, cfg.ServerPort, extra.ServerProtocol, extra.Servers)
	mode := normalizeServerMode(extra.ServerMode, len(servers) > 1)
	probeSeconds := extra.PrimaryCheckSeconds
	if probeSeconds <= 0 {
		probeSeconds = 30
	}
	env := &tunnelEnv{
		cfg: cfg, proxyCfgs: proxyCfgs, visitorCfgs: visitorCfgs,
		nativeLoad: newNativeLoader(configFileName),
		chain:      dialChain,
		probeTTL:   time.Duration(probeSeconds) * time.Second / 2,
	}
	startTunnels(buildTargets(env, servers), mode, probeSeconds)

	if port := egressSocksPort(extra); port != 0 {
		go startEgressSocksServer(port, extra.EgressSocksAuth, extra.EgressSocksUser, extra.EgressSocksPass)
	}
	if port := egressShadowsocksPort(extra); port != 0 {
		go startEgressShadowsocksServer(port, extra.EgressShadowsocksMethod, extra.EgressShadowsocksPassword)
	}

	select {}
}

// logFile — открытый файл winssh-tunnel.log, если включено логирование на
// диск (--log). Пакетная переменная: на Windows под службой дополнительно
// нужен её хендл, чтобы перенаправить туда же stdout/stderr (см.
// redirectStdHandlesToLog в service_windows.go) — без этого паники и
// аварийные дампы Go в режиме службы пропадали бы бесследно.
var logFile *os.File

// setupFileLogging открывает winssh-tunnel.log в текущей рабочей папке
// (к этому моменту уже сделан chdir в папку конфига) и переключает
// стандартный log на запись в файл, с ротацией при превышении 5 МБ.
// Вызывается ТОЛЬКО если передан --log/-L — без этого флага НИКАКИЕ логи
// (ни этот файл, ни winssh-tunnel-boot.log, см. bootlog_windows.go) на диск
// не пишутся, ни в одном режиме запуска (консоль/служба/планировщик).
func setupFileLogging() {
	const name = "winssh-tunnel.log"
	if st, err := os.Stat(name); err == nil && st.Size() > 5<<20 {
		_ = os.Remove(name + ".1")
		_ = os.Rename(name, name+".1")
	}
	f, err := os.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		log.Printf("--log: не могу открыть %s: %v", name, err)
		return
	}
	logFile = f
	log.SetOutput(f)
	log.Printf("=== winssh-tunnel запущен (--log), pid=%d ===", os.Getpid())
}

// main — тонкая точка входа. Вся боевая логика — в runApp(). Здесь только
// разбор режима запуска: обычная консоль, установка/удаление Windows-службы,
// или запуск под управлением Service Control Manager. Платформо-зависимая
// часть — в service_windows.go (Windows) и service_other.go (остальные).
func main() {
	args := parseArgs(os.Args[1:])

	// Путь до конфига: -c/--config, если дан, иначе — "frpc.toml" рядом с
	// exe (старое поведение). У служб Windows рабочая директория по
	// умолчанию — C:\Windows\System32, а не папка exe, так что без явного
	// chdir host_key/frpc.toml/id_rsa искались бы не там. Переходим в
	// папку ВЫБРАННОГО конфига (а не обязательно в папку exe) — так с
	// одного exe можно поднять несколько служб с разными конфигами и
	// host_key в разных папках, каждая при этом изолирована.
	configPath := expandWinEnv(args.Config)
	if configPath == "" {
		if exe, err := os.Executable(); err == nil {
			configPath = filepath.Join(filepath.Dir(exe), "frpc.toml")
		} else {
			configPath = "frpc.toml"
		}
	}
	if abs, err := filepath.Abs(configPath); err == nil {
		configPath = abs
	}
	if err := os.Chdir(filepath.Dir(configPath)); err != nil {
		log.Printf("не смог перейти в папку конфига (%s): %v", filepath.Dir(configPath), err)
	}
	configFileName = filepath.Base(configPath)

	if args.Log {
		setupFileLogging()
	}

	runServiceAware(args, runApp)
}
