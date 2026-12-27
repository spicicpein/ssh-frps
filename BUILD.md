# Сборка winssh-tunnel.exe (один файл на все версии Windows)

Один и тот же exe (из одного и того же кода, без сборочных флагов под
конкретную версию Windows) покрывает Windows 7 SP1 / 8 / 8.1 / 10 / 11 и
Server 2008R2 и новее — x64 и x86 (386), две отдельные сборки, см. ниже.
Собирается патченым тулчейном [XTLS/go-win7](https://github.com/XTLS/go-win7):
стандартный Go после 1.20 требует Windows 10, а наш код и зависимости
(Shadowsocks и др.) требуют Go 1.23+. Режим шелла (ConPTY или winpty)
выбирается при запуске сессии, не при сборке.

Windows Vista / Server 2008 (не R2) НЕ поддерживаются и поддерживаться не
будут: это предел самого go-win7 (и ванильный Go перестал собирать под Vista
ещё на 1.10.8) — не ограничение этой программы. Для Vista/2008 нужен отдельный,
принципиально другой проект.

## Сборка

```bash
# 1. тулчейн (готовый архив из релизов go-win7, для linux-хоста)
curl -L -o go-win7.zip https://github.com/XTLS/go-win7/releases/latest/download/go-for-win7-linux-amd64.zip
unzip go-win7.zip -d go-win7-sdk

# 2. сборка x64 (зависимости лежат в vendor/, сеть не нужна)
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GOFLAGS=-mod=vendor \
  ./go-win7-sdk/bin/go build -trimpath -ldflags="-s -w" -o winssh-tunnel.exe .

# 3. сборка x86 (32-бит, для старых 32-битных установок Windows 7/2012)
GOOS=windows GOARCH=386 CGO_ENABLED=0 GOFLAGS=-mod=vendor \
  ./go-win7-sdk/bin/go build -trimpath -ldflags="-s -w" -o winssh-tunnel-x86.exe .
```

Оба exe самодостаточны: winpty встроен через `go:embed` (`assets/winpty/`),
рядом ничего класть не нужно. Файлы winpty распаковываются в папку программы
только на системах без ConPTY. Конфиг (`frpc.toml`) один и тот же для обеих
сборок и для всех версий Windows — разницы в формате нет.

x86-сборка собирается и проходит `go vet` чисто (см. "Проверка" ниже), но пока
не подтверждена тестами на реальном 32-битном железе — при первом
использовании стоит это проверить отдельно.

## Встроенный winpty

Источник: https://github.com/rprichard/winpty/releases/download/0.4.3/winpty-0.4.3-msvc2015.zip
→ `x64/bin/winpty.dll`, `x64/bin/winpty-agent.exe`

```
SHA256:
winpty.dll:        936f611c2129600d35ab7aad45546a837f4f3a9ca7f673e5d66b48c313b9cd75
winpty-agent.exe:  9add1a61155ec47cf6f347faf776b746eebbde1dc9360d81b8a909da34650642
```
Эти же хеши зашиты в `winpty_assets_windows.go`: при несовпадении встроенных
данных распаковка отказывается работать.

## Патчи в vendor/github.com/iamacarpet/go-winpty

Библиотека go-winpty в `vendor/` **изменена** (места помечены
`PATCH(winssh-tunnel)` в `winpty.go`). Если пересоздавать `vendor/` с нуля,
патчи нужно перенести:

1. Ошибка запуска процесса: оригинал передавал в `winpty_spawn` нулевые
   указатели, из-за чего причина терялась, и оставлял висеть
   `winpty-agent.exe`. Теперь возвращаются текст ошибки winpty и код
   `CreateProcess`, агент освобождается.
2. `AgentProcessHandle()` — хендл процесса агента; нужен, чтобы поместить
   агента в Job Object и убивать его вместе с шеллом.

## Проверка

```bash
CGO_ENABLED=0 go test -mod=vendor ./...                # логика, тесты с curl
GOOS=windows GOARCH=amd64 go vet -mod=vendor .         # статическая проверка под Windows x64
GOOS=windows GOARCH=386 go vet -mod=vendor .           # то же под Windows x86
```

## Зависимости нативных транспортов (frp 0.55.1)

Для KCP/QUIC/WebSocket используется официальный клиент `github.com/fatedier/frp
v0.55.1` как библиотека. Среда сборки без доступа к `proxy.golang.org`, поэтому
в `go.mod` модули `golang.org/x/*`, `google.golang.org/*`, `k8s.io/*` и др.
заменены (`replace`) на их зеркала на GitHub с теми же версиями, а два модуля
лежат в `third_party/`:

- `third_party/yamux` — форк yamux (тег v0.2.0 из fatedier/yamux): закреплённый в
  frp 0.55.1 коммит удалён из репозитория; формат кадров yamux стандартный,
  совместимость подтверждена тестами против настоящего frps 0.55.1.
- `third_party/grpc-stub` — пустая заглушка `google.golang.org/grpc` (на неё
  ссылается только go.mod старой зависимости).

Исходники всех зависимостей лежат в `vendor/`, при обычной сборке сеть не нужна.
**Пересоздавать `vendor/` командой `go mod vendor` нужно осторожно:** она
перезапишет пропатченный `vendor/github.com/iamacarpet/go-winpty` (см. выше) —
после неё верните его из git.

## Сквозные тесты против настоящего frps

```bash
# официальный frps 0.55.1: https://github.com/fatedier/frp/releases/tag/v0.55.1
FRPS_BIN=/путь/к/frps go test -count=1 -run E2E -v .
```
Проверяются ssh, tcp, websocket, kcp, quic и режим primary на двух серверах
(падение основного, переключение на резервный, возврат). Без `FRPS_BIN` эти
тесты пропускаются.
