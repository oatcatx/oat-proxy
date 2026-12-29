package assets

import "embed"

//go:embed web
var Web embed.FS

//go:embed templates
var Templates embed.FS

//go:embed systemd
var Systemd embed.FS

//go:embed net-tune.conf
var NetTuneConf []byte
