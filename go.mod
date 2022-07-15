module salsa.debian.org/mdosch/go-sendxmpp

go 1.17

replace github.com/mattn/go-xmpp => /home/martin/build/go-xmpp
require (
	github.com/ProtonMail/gopenpgp/v2 v2.4.8
	github.com/beevik/etree v1.1.0
	github.com/gabriel-vasile/mimetype v1.4.1
	github.com/mattn/go-xmpp v0.0.0-20220712221724-2eb234970ce7
	github.com/pborman/getopt/v2 v2.1.0
	salsa.debian.org/mdosch/xmppsrv v0.1.1
)

require (
	github.com/ProtonMail/go-crypto v0.0.0-20220714114130-e85cedf506cd // indirect
	github.com/ProtonMail/go-mime v0.0.0-20220429130430-2192574d760f // indirect
	github.com/pkg/errors v0.9.1 // indirect
	golang.org/x/crypto v0.0.0-20220622213112-05595931fe9d // indirect
	golang.org/x/net v0.0.0-20220708220712-1185a9018129 // indirect
	golang.org/x/text v0.3.7 // indirect
)
