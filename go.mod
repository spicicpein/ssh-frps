module winssh-tunnel

go 1.23.0

require (
	github.com/UserExistsError/conpty v0.1.4
	github.com/fatedier/frp v0.55.1
	github.com/gliderlabs/ssh v0.3.8
	github.com/go-gost/go-shadowsocks2 v0.1.4
	github.com/gofrp/tiny-frpc v0.1.3
	github.com/pelletier/go-toml/v2 v2.4.3
	github.com/pkg/sftp v1.13.7
	golang.org/x/crypto v0.31.0
)

require (
	github.com/Azure/go-ntlmssp v0.0.0-20200615164410-66371956d46c // indirect
	github.com/armon/go-socks5 v0.0.0-20160902184237-e75332964ef5 // indirect
	github.com/coreos/go-oidc/v3 v3.6.0 // indirect
	github.com/fatedier/golib v0.4.0 // indirect
	github.com/go-jose/go-jose/v3 v3.0.1 // indirect
	github.com/go-task/slim-sprig v0.0.0-20230315185526-52ccab3ef572 // indirect
	github.com/golang/protobuf v1.5.3 // indirect
	github.com/golang/snappy v0.0.4 // indirect
	github.com/google/pprof v0.0.0-20210720184732-4bb14d4b1be1 // indirect
	github.com/gorilla/mux v1.8.0 // indirect
	github.com/hashicorp/yamux v0.1.1 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/klauspost/cpuid/v2 v2.2.6 // indirect
	github.com/klauspost/reedsolomon v1.12.0 // indirect
	github.com/onsi/ginkgo/v2 v2.11.0 // indirect
	github.com/pion/dtls/v2 v2.2.7 // indirect
	github.com/pion/logging v0.2.2 // indirect
	github.com/pion/stun/v2 v2.0.0 // indirect
	github.com/pion/transport/v2 v2.2.1 // indirect
	github.com/pion/transport/v3 v3.0.1 // indirect
	github.com/pires/go-proxyproto v0.7.0 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/quic-go/quic-go v0.41.0 // indirect
	github.com/samber/lo v1.39.0 // indirect
	github.com/spf13/cobra v1.8.0 // indirect
	github.com/spf13/pflag v1.0.5 // indirect
	github.com/templexxx/cpu v0.1.0 // indirect
	github.com/templexxx/xorsimd v0.4.2 // indirect
	github.com/tjfoc/gmsm v1.4.1 // indirect
	github.com/xtaci/kcp-go/v5 v5.6.7 // indirect
	go.uber.org/mock v0.3.0 // indirect
	golang.org/x/exp v0.0.0-20221205204356-47842c84f3db // indirect
	golang.org/x/mod v0.11.0 // indirect
	golang.org/x/net v0.21.0 // indirect
	golang.org/x/oauth2 v0.10.0 // indirect
	golang.org/x/sync v0.3.0 // indirect
	golang.org/x/time v0.3.0 // indirect
	golang.org/x/tools v0.9.3 // indirect
	google.golang.org/appengine v1.6.7 // indirect
	google.golang.org/protobuf v1.31.0 // indirect
	gopkg.in/ini.v1 v1.67.0 // indirect
	gopkg.in/yaml.v2 v2.4.0 // indirect
	k8s.io/apimachinery v0.27.4 // indirect
	k8s.io/utils v0.0.0-20230209194617-a36077c30491 // indirect
	sigs.k8s.io/json v0.0.0-20221116044647-bc3834ca7abd // indirect
	sigs.k8s.io/yaml v1.3.0 // indirect
)

require (
	github.com/anmitsu/go-shlex v0.0.0-20200514113438-38f4b401e2be // indirect
	github.com/iamacarpet/go-winpty v1.0.4 // only for -tags legacy
	github.com/kr/fs v0.1.0 // indirect
	github.com/riobard/go-bloom v0.0.0-20200614022211-cdc8013cb5b3 // indirect
	github.com/zeebo/blake3 v0.2.4 // indirect
	golang.org/x/sys v0.32.0
)

// ── Подмены для frp v0.55.1 (нативные транспорты: tcp/kcp/quic/websocket/wss) ──
// Часть модулей (golang.org/x/*, google.golang.org/*, k8s.io/* ...) заменена на
// их зеркала на GitHub с теми же версиями: сборочная среда без доступа к
// golang.org/proxy. Исходники лежат в vendor/, при обычной сборке эти replace
// ничего не скачивают. См. third_party/README.txt.
replace github.com/hashicorp/yamux => ./third_party/yamux

replace google.golang.org/grpc => ./third_party/grpc-stub

replace golang.org/x/crypto => github.com/golang/crypto v0.31.0

replace golang.org/x/net => github.com/golang/net v0.21.0

replace golang.org/x/oauth2 => github.com/golang/oauth2 v0.10.0

replace golang.org/x/sync => github.com/golang/sync v0.3.0

replace golang.org/x/time => github.com/golang/time v0.3.0

replace golang.org/x/sys => github.com/golang/sys v0.32.0

replace golang.org/x/text => github.com/golang/text v0.14.0

replace golang.org/x/exp => github.com/golang/exp v0.0.0-20221205204356-47842c84f3db

replace golang.org/x/mod => github.com/golang/mod v0.11.0

replace golang.org/x/tools => github.com/golang/tools v0.9.3

replace golang.org/x/term => github.com/golang/term v0.16.0

replace golang.org/x/xerrors => github.com/golang/xerrors v0.0.0-20191204190536-9bdfabe68543

replace gopkg.in/ini.v1 => github.com/go-ini/ini v1.67.0

replace gopkg.in/yaml.v2 => ./third_party/yaml-v2

replace gopkg.in/yaml.v3 => ./third_party/yaml-v3

replace k8s.io/apimachinery => github.com/kubernetes/apimachinery v0.27.4

replace k8s.io/client-go => github.com/kubernetes/client-go v0.27.4

replace k8s.io/utils => github.com/kubernetes/utils v0.0.0-20230209194617-a36077c30491

replace sigs.k8s.io/json => github.com/kubernetes-sigs/json v0.0.0-20221116044647-bc3834ca7abd

replace sigs.k8s.io/yaml => github.com/kubernetes-sigs/yaml v1.3.0

replace google.golang.org/protobuf => github.com/protocolbuffers/protobuf-go v1.31.0

replace google.golang.org/appengine => github.com/golang/appengine v1.6.7

replace go.uber.org/mock => github.com/uber-go/mock v0.3.0

replace cloud.google.com/go/compute/metadata => github.com/googleapis/google-cloud-go/compute/metadata v0.2.3

replace cloud.google.com/go/compute => github.com/googleapis/google-cloud-go/compute v1.20.1

replace cloud.google.com/go => github.com/googleapis/google-cloud-go v0.110.2

replace google.golang.org/api => github.com/googleapis/google-api-go-client v0.126.0

replace google.golang.org/genproto/googleapis/api => github.com/googleapis/go-genproto/googleapis/api v0.0.0-20230530153820-e85fd2cbaebc

replace google.golang.org/genproto/googleapis/rpc => github.com/googleapis/go-genproto/googleapis/rpc v0.0.0-20230530153820-e85fd2cbaebc

replace gopkg.in/check.v1 => github.com/go-check/check v0.0.0-20161208181325-20d25e280405
