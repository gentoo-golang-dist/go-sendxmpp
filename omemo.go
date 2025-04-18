// Copyright Martin Dosch.
// Use of this source code is governed by the BSD-2-clause
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/gob"
	"fmt"
	"io"
	"math/big"
	"os"

	"github.com/beevik/etree"        // BSD-2-clause
	"golang.org/x/crypto/curve25519" // BSD-3-Clause
)

type omemoPrivKeyBundle struct {
	DeviceID *big.Int
	PrivKey  [32]byte
	PubKey   [32]byte
}

func omemoGenPrivKey(jid string) (opkb omemoPrivKeyBundle, err error) {
	_, err = rand.Read(opkb.PrivKey[:])
	if err != nil {
		return
	}

	max := big.NewInt(2147483647)
	opkb.DeviceID, err = rand.Int(rand.Reader, max)
	if err != nil {
		return
	}
	curve25519.ScalarBaseMult(&opkb.PubKey, &opkb.PrivKey)
	err = omemoWritePrivKey(jid, opkb)
	if err != nil {
		return
	}
	return
}

func omemoGetPrivKeyLoc(jid string) (string, error) {
	dataDir, err := getDataPath(fsFriendlyJid(jid), true)
	if err != nil {
		return strError, fmt.Errorf("omemo: get privkey location: %w", err)
	}
	dataFile := dataDir + "omemo.bin"
	return dataFile, nil
}

func omemoWritePrivKey(jid string, opkb omemoPrivKeyBundle) (err error) {
	path, err := omemoGetPrivKeyLoc(jid)
	f, err := os.Create(path)
	if err != nil {
		return
	}
	defer f.Close()
	g := gob.NewEncoder(f)
	g.Encode(opkb)
	return
}

func omemoReadPrivKey(jid string) (opkb omemoPrivKeyBundle, err error) {
	path, err := omemoGetPrivKeyLoc(jid)
	if err != nil {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	g := gob.NewDecoder(f)
	err = g.Decode(&opkb)
	return
}

func omemoEncrypt(opkb omemoPrivKeyBundle, jid string, recipient recipientsType, msg string) (omemoMsg string, err error) {
	recipientPubKey, err := base64.StdEncoding.DecodeString(recipient.OMEMO[0].Keys.Prekeys.PreKeyPublic[0].Text)
	if err != nil {
		return
	}

	var tmpPrivKey, recipientPubKeyArray [32]byte
	_, err = rand.Read(tmpPrivKey[:])
	if err != nil {
		return
	}
	copy(recipientPubKeyArray[:], recipientPubKey[0:32])
	sharedSecret, err := curve25519.X25519(tmpPrivKey[:], recipientPubKeyArray[:])
	if err != nil {
		return
	}
	block, err := aes.NewCipher(sharedSecret[:])
	if err != nil {
		return
	}
	iv := make([]byte, 16)
	_, err = io.ReadFull(rand.Reader, iv)
	if err != nil {
		return
	}
	plainBytes := padPKCS7([]byte(msg), aes.BlockSize)
	ciphertext := make([]byte, len(plainBytes))
	mode := cipher.NewCBCEncrypter(block, iv)
	mode.CryptBlocks(ciphertext, plainBytes)

	omemoCrypt := etree.NewDocument()
	omemoCrypt.WriteSettings.AttrSingleQuote = true
	omemoCryptMsg := omemoCrypt.CreateElement("message")
	omemoCryptMsg.CreateAttr("to", recipient.Jid)
	omemoCryptMsg.CreateAttr("from", jid)
	omemoCryptMsg.CreateAttr("id", getID())
	omemoCryptMsgEnc := omemoCryptMsg.CreateElement("encrypted")
	omemoCryptMsgEnc.CreateAttr("xmlns", nsOMEMO)
	omemoCryptMsgEncHe := omemoCryptMsgEnc.CreateElement("header")
	omemoCryptMsgEncHe.CreateAttr("sid", opkb.DeviceID.String())
	omemoCryptMsgEncHeKey := omemoCryptMsgEncHe.CreateElement("key")
	omemoCryptMsgEncHeKey.CreateAttr("rid", recipient.OMEMO[0].Rid)
	omemoCryptMsgEncHeKey2 := omemoCryptMsgEncHe.CreateElement("key")
	omemoCryptMsgEncHeKey2.CreateAttr("prekey", "true")
	omemoCryptMsgEncHeKey2.CreateAttr("rid", recipient.OMEMO[0].Keys.Prekeys.PreKeyPublic[0].PreKeyId)
	omemoCryptMsgEncHeIv := omemoCryptMsgEncHe.CreateElement("iv")
	omemoCryptMsgEncHeIv.CreateText(base64.StdEncoding.EncodeToString(iv))
	omemoCryptMsgEncPay := omemoCryptMsgEnc.CreateElement("payload")
	omemoCryptMsgEncPay.CreateText(base64.StdEncoding.EncodeToString(ciphertext))
	omemoCryptMsgStore := omemoCryptMsg.CreateElement("store")
	omemoCryptMsgStore.CreateAttr("xmlns", nsHints)
	omemoCryptMsgBody := omemoCryptMsg.CreateElement("body")
	omemoCryptMsgBody.CreateText("This message is OMEMO encrypted but your client doesn't seem to support it.")
	omemoMsg, err = omemoCrypt.WriteToString()

	return
}

func padPKCS7(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padtext := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(data, padtext...)
}
