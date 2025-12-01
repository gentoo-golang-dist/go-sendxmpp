module salsa.debian.org/mdosch/go-sendxmpp

go 1.24.0

toolchain go1.24.4

replace github.com/xmppo/go-xmpp => /home/martin/build/go-xmpp

require (
	github.com/ProtonMail/gopenpgp/v3 v3.3.0
	github.com/beevik/etree v1.6.0
	github.com/gabriel-vasile/mimetype v1.4.11
	github.com/google/uuid v1.6.0
	github.com/pborman/getopt/v2 v2.1.0
	github.com/xmppo/go-xmpp v0.2.19-0.20251201175438-28acc10ee4ba
	golang.org/x/crypto v0.45.0
	golang.org/x/net v0.47.0
	salsa.debian.org/mdosch/xmppsrv v0.3.3
)

require (
	github.com/ProtonMail/go-crypto v1.3.0 // indirect
	github.com/cloudflare/circl v1.6.1 // indirect
	golang.org/x/sys v0.38.0 // indirect
	golang.org/x/text v0.31.0 // indirect
)
