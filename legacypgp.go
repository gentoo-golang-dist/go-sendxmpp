// Copyright Martin Dosch.
// Use of this source code is governed by the BSD-2-clause
// license that can be found in the LICENSE file.

// TODO: Add more logging
package main

import (
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/ProtonMail/gopenpgp/v3/crypto" // MIT License
	"github.com/beevik/etree"                  // BSD-2-clause
	"github.com/xmppo/go-xmpp"                 // BSD-3-Clause
)

func legacyPGPEncrypt(client *xmpp.Client, oxPrivKey *crypto.Key, recipient string, keyRing crypto.KeyRing, message string) (string, error) {
	if message == "" {
		return "", nil
	}
	ownJid := strings.Split(client.JID(), "/")[0]
	if recipient != ownJid {
		opk, err := oxPrivKey.GetPublicKey()
		if err == nil {
			ownKey, _ := crypto.NewKey(opk)
			_ = keyRing.AddKey(ownKey)
		}
	}
	legacyPGP := etree.NewDocument()
	legacyPGP.WriteSettings.AttrSingleQuote = true
	legacyPGPMsg := legacyPGP.CreateElement("message")
	legacyPGPMsg.CreateAttr("to", recipient)
	legacyPGPMsgBody := legacyPGPMsg.CreateElement("body")
	legacyPGPMsgBody.CreateText("This message is encrypted using XEP-0027 PGP encryption.")
	legacyPGPMsgX := legacyPGPMsg.CreateElement("x")
	legacyPGPMsgX.CreateAttr("xmlns", nsJabberEncrypted)
	pgpEncrypt, err := crypto.PGP().Encryption().
		Recipients(&keyRing).
		SigningKey(oxPrivKey).New()
	if err != nil {
		return strError, fmt.Errorf("legacyPGPEncrypt: failed to create pgp encryption interface: %w", err)
	}
	pgpMessage, err := pgpEncrypt.Encrypt([]byte(message))
	if err != nil {
		return strError, fmt.Errorf("legacyPGPEncrypt: failed to create pgp message: %w", err)
	}
	legacyPGPMsgX.CreateText(base64.StdEncoding.EncodeToString(pgpMessage.Bytes()))
	lpm, err := legacyPGP.WriteToString()
	if err != nil {
		return strError, fmt.Errorf("legacyPGPEncrypt: failed to create xml for ox message: %w", err)
	}

	return lpm, nil
}
