package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"runtime"
	"strings"
	"sync"
	"time"

	fclient "github.com/fatedier/frp/client"
	fauth "github.com/fatedier/frp/pkg/auth"
	fconfig "github.com/fatedier/frp/pkg/config"
	fv1 "github.com/fatedier/frp/pkg/config/v1"
	fmsg "github.com/fatedier/frp/pkg/msg"
	flog "github.com/fatedier/frp/pkg/util/log"
	fversion "github.com/fatedier/frp/pkg/util/version"
	fxlog "github.com/fatedier/frp/pkg/util/xlog"
)

// ═══════════════════════════════════════════════════════════════════════
//  Нативные транспорты frps (протокол frp 0.55.1, а не SSH-шлюз):
//     tcp        — TCP на bindPort сервера (по умолчанию с TLS и tcpMux);
//     kcp        — KCP поверх UDP на kcpBindPort (быстрее на каналах с потерями);
//     quic       — QUIC поверх UDP на quicBindPort;
//     websocket  — WebSocket на bindPort (проходит через HTTP-инфраструктуру);
//     wss        — WebSocket поверх TLS.
//  Для kcp/quic serverPort = UDP-порт kcpBindPort/quicBindPort на frps.
//  Клиентская часть — официальный клиент frp (client.NewControl), поэтому
//  совместимость с frps 0.55.1 полная. Дополнительные параметры берутся из
//  стандартных секций frpc.toml ([transport], transport.tls.*, tcpMux, heartbeat...).
//
//  ВАЖНО: SSH-шлюз frps (sshTunnelGateway) — только TCP. KCP/QUIC/WebSocket
//  доступны ТОЛЬКО в нативном режиме. Режим сервера выбирается параметром
//  serverProtocol / [[servers]].protocol ("ssh" по умолчанию = как раньше).
// ═══════════════════════════════════════════════════════════════════════

const (
	protoSSH       = "ssh"
	protoTCP       = "tcp"
	protoKCP       = "kcp"
	protoQUIC      = "quic"
	protoWebsocket = "websocket"
	protoWSS       = "wss"
)

func normalizeProtocol(p, where string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "", protoSSH:
		return protoSSH
	case protoTCP:
		return protoTCP
	case protoKCP:
		return protoKCP
	case protoQUIC:
		return protoQUIC
	case protoWebsocket:
		return protoWebsocket
	case protoWSS:
		return protoWSS
	default:
		logf("%s: неизвестный протокол %q (ssh/tcp/kcp/quic/websocket/wss), использую ssh", where, p)
		return protoSSH
	}
}

func isNativeProtocol(p string) bool { return p != protoSSH }

// isUDPProtocol — транспорты поверх UDP: HTTP/SOCKS-прокси connectProxy на них
// не действуют (пропускают только TCP).
func isUDPProtocol(p string) bool { return p == protoKCP || p == protoQUIC }

var logf = log.Printf

var frpLogOnce sync.Once

// initFrpLogger — единый вывод логов нативного клиента frp (в консоль/stdout).
func initFrpLogger(level string) {
	frpLogOnce.Do(func() {
		if level == "" {
			level = "info"
		}
		flog.InitLogger("console", level, 3, true)
	})
}

// nativeLoader заново читает frpc.toml официальным загрузчиком frp: у каждой
// сессии свои независимые копии конфигураций прокси.
type nativeLoader func() (*fv1.ClientCommonConfig, []fv1.ProxyConfigurer, []fv1.VisitorConfigurer, error)

func newNativeLoader(path string) nativeLoader {
	return func() (*fv1.ClientCommonConfig, []fv1.ProxyConfigurer, []fv1.VisitorConfigurer, error) {
		c, p, v, _, err := fconfig.LoadClientConfig(path, false)
		return c, p, v, err
	}
}

// nativeCommonFor — конфигурация frp для конкретного сервера и способа
// подключения.
func nativeCommonFor(base *fv1.ClientCommonConfig, s frpsServer, d namedDialer) *fv1.ClientCommonConfig {
	c := *base
	c.ServerAddr, c.ServerPort = s.host, s.port
	c.Transport.Protocol = s.protocol
	if s.token != "" {
		c.Auth.Token = s.token
		if c.Auth.Method == "" {
			c.Auth.Method = fv1.AuthMethodToken
		}
	}
	c.Transport.ProxyURL = d.proxyURL
	// Для быстрого переключения между серверами сокращаем таймауты обнаружения
	// обрыва, если пользователь их не менял (значения frp по умолчанию):
	//  - при tcpMux (по умолчанию включён) таймаут heartbeat НЕ проверяется,
	//    обрыв ловит keepalive yamux: transport.tcpMuxKeepaliveInterval 30 -> 10 с
	//    (обнаружение ~ интервал + 10 с). У UDP-транспортов kcp/quic нет RST, и
	//    только он спасает от «зависшего» туннеля;
	//  - без tcpMux работает heartbeat: 30/90 -> 10/30 с.
	// Свои значения в frpc.toml (transport.tcpMuxKeepaliveInterval,
	// heartbeatInterval/heartbeatTimeout) имеют приоритет; значения, равные
	// умолчаниям frp, считаются «не заданными».
	if c.Transport.TCPMuxKeepaliveInterval == 30 {
		c.Transport.TCPMuxKeepaliveInterval = 10
	}
	if c.Transport.HeartbeatInterval == 30 && c.Transport.HeartbeatTimeout == 90 {
		c.Transport.HeartbeatInterval, c.Transport.HeartbeatTimeout = 10, 30
	}
	return &c
}

// nativeLogin подключается к frps выбранным транспортом и проходит логин.
// Возвращает управляющее соединение и коннектор (для рабочих соединений).
func nativeLogin(ctx context.Context, common *fv1.ClientCommonConfig, setter fauth.Setter, runID string) (net.Conn, fclient.Connector, string, error) {
	connector := fclient.NewConnector(ctx, common)
	if err := connector.Open(); err != nil {
		return nil, nil, "", err
	}
	conn, err := connector.Connect()
	if err != nil {
		connector.Close()
		return nil, nil, "", err
	}
	fail := func(err error) (net.Conn, fclient.Connector, string, error) {
		conn.Close()
		connector.Close()
		return nil, nil, "", err
	}
	loginMsg := &fmsg.Login{
		Arch:      runtime.GOARCH,
		Os:        runtime.GOOS,
		PoolCount: common.Transport.PoolCount,
		User:      common.User,
		Version:   fversion.Full(),
		Timestamp: time.Now().Unix(),
		RunID:     runID,
		Metas:     common.Metadatas,
	}
	if err := setter.SetLogin(loginMsg); err != nil {
		return fail(err)
	}
	if err := fmsg.WriteMsg(conn, loginMsg); err != nil {
		return fail(err)
	}
	var resp fmsg.LoginResp
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if err := fmsg.ReadMsgInto(conn, &resp); err != nil {
		return fail(err)
	}
	_ = conn.SetReadDeadline(time.Time{})
	if resp.Error != "" {
		return fail(fmt.Errorf("frps отклонил вход: %s", resp.Error))
	}
	return conn, connector, resp.RunID, nil
}

// nativeLoginTimeout — nativeLogin с общим лимитом по времени.
func nativeLoginTimeout(parent context.Context, cancel context.CancelFunc, common *fv1.ClientCommonConfig, setter fauth.Setter) (net.Conn, fclient.Connector, string, error) {
	type res struct {
		conn      net.Conn
		connector fclient.Connector
		runID     string
		err       error
	}
	ch := make(chan res, 1)
	go func() {
		c, k, id, err := nativeLogin(parent, common, setter, "")
		ch <- res{c, k, id, err}
	}()
	select {
	case r := <-ch:
		return r.conn, r.connector, r.runID, r.err
	case <-time.After(connectTimeout):
		cancel() // прерывает dial; запоздавший результат закроем сами
		go func() {
			if r := <-ch; r.err == nil {
				r.conn.Close()
				r.connector.Close()
			}
		}()
		return nil, nil, "", fmt.Errorf("таймаут подключения к %s:%d (%s)", common.ServerAddr, common.ServerPort, connectTimeout)
	}
}

// nativeSession — установленный нативный туннель (все прокси сервера сразу).
type nativeSession struct {
	ctl       *fclient.Control
	connector fclient.Connector
	cancel    context.CancelFunc
	once      sync.Once
}

func (s *nativeSession) Done() <-chan struct{} { return s.ctl.Done() }
func (s *nativeSession) Close() {
	s.once.Do(func() {
		_ = s.ctl.Close()
		_ = s.connector.Close()
		s.cancel()
	})
}

// establishNative поднимает нативный туннель к одному серверу, перебирая
// способы подключения из chain (для kcp/quic — только прямое: UDP через
// HTTP/SOCKS-прокси не идёт).
func establishNative(load nativeLoader, s frpsServer, chain []namedDialer) (tunnelSession, error) {
	var errs []string
	for _, d := range chain {
		if d.proxyURL != "" && isUDPProtocol(s.protocol) {
			errs = append(errs, fmt.Sprintf("%s: транспорт %s идёт по UDP и не работает через прокси", d.name, s.protocol))
			continue
		}
		base, proxyCfgs, visitorCfgs, err := load()
		if err != nil {
			return nil, fmt.Errorf("конфиг frp: %w", err)
		}
		initFrpLogger(base.Log.Level)
		common := nativeCommonFor(base, s, d)
		common.Complete()

		logf("%s: пробую %s через %s...", s.label, s.protocol, d.name)
		ctx, cancel := context.WithCancel(fxlog.NewContext(context.Background(), fxlog.New()))
		setter := fauth.NewAuthSetter(common.Auth)
		conn, connector, runID, err := nativeLoginTimeout(ctx, cancel, common, setter)
		if err != nil {
			cancel()
			errs = append(errs, fmt.Sprintf("%s: %v", d.name, err))
			continue
		}
		ctl, err := fclient.NewControl(ctx, &fclient.SessionContext{
			Common:        common,
			RunID:         runID,
			Conn:          conn,
			ConnEncrypted: true,
			AuthSetter:    setter,
			Connector:     connector,
		})
		if err != nil {
			conn.Close()
			connector.Close()
			cancel()
			errs = append(errs, fmt.Sprintf("%s: %v", d.name, err))
			continue
		}
		ctl.SetInWorkConnCallback(func(*fv1.ProxyBaseConfig, net.Conn, *fmsg.StartWorkConn) bool { return true })
		ctl.Run(proxyCfgs, visitorCfgs)
		return &nativeSession{ctl: ctl, connector: connector, cancel: cancel}, nil
	}
	return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
}

// probeNative — «жив ли frps»: полноценный логин выбранным транспортом без
// регистрации прокси и сразу выход.
func probeNative(load nativeLoader, s frpsServer, chain []namedDialer) bool {
	for _, d := range chain {
		if d.proxyURL != "" && isUDPProtocol(s.protocol) {
			continue
		}
		base, _, _, err := load()
		if err != nil {
			return false
		}
		initFrpLogger(base.Log.Level)
		common := nativeCommonFor(base, s, d)
		common.Complete()
		ctx, cancel := context.WithCancel(fxlog.NewContext(context.Background(), fxlog.New()))
		conn, connector, _, err := nativeLoginTimeout(ctx, cancel, common, fauth.NewAuthSetter(common.Auth))
		if err == nil {
			conn.Close()
			connector.Close()
			cancel()
			return true
		}
		cancel()
	}
	return false
}
