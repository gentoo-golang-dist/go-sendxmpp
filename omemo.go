// Copyright Martin Dosch.
// Use of this source code is governed by the BSD-2-clause
// license that can be found in the LICENSE file.

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	_ "crypto/rsa"
	"crypto/sha256"
	_ "crypto/x509"
	"encoding/base64"
	"encoding/gob"
	_ "encoding/pem"
	"fmt"
	"io"
	"math/big"
	"os"
	_ "strings"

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
	err = g.Encode(opkb)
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
	//var recipientPubKeyArray [32]byte
	//sharedSecret, err := curve25519.X25519(tmpPrivKey[:], recipientPubKeyArray[:])
	//if err != nil {
	//	return
	//}
	//block, err := aes.NewCipher(sharedSecret[:])
	aesKey := make([]byte, 16) // AES-128 key is 16 bytes
	_, err = rand.Read(aesKey)
	if err != nil {
		return
	}
	iv := make([]byte, 16)
	_, err = io.ReadFull(rand.Reader, iv)
	if err != nil {
		return
	}
	nonce := iv[:12] // First 12 bytes as the nonce
	aad := iv[12:]   // Remaining 4 bytes as associated authenticated data (AAD)
	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return
	}
	aesGCM, err := cipher.NewGCM(block)
	if err != nil {
		return
	}
	// plainBytes := padPKCS7([]byte(msg), aes.BlockSize)
	// ciphertext := make([]byte, len(plainBytes))
	// mode := cipher.NewCBCEncrypter(block, nonce)
	// mode.CryptBlocks(ciphertext, plainBytes)
	ciphertext := aesGCM.Seal(nil, nonce, []byte(fmt.Sprintf("<body>%s</body>", msg)), aad)
	authTag := ciphertext[len(ciphertext)-aesGCM.Overhead():]
	payloadKey := append(aesKey, authTag...)
	// authTag := ciphertext[len(ciphertext)-aesGCM.Overhead():]
	// payloadKey := append(aesKey, authTag...)
	// encryptedPayloads := make(map[string]string)
	var encryptedPayloads []byte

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
	for _, r := range recipient.OMEMO {
		println("enc for begin")
		//recipientPubKey, err := base64.StdEncoding.DecodeString(r.Keys.Prekeys.PreKeyPublic[0].Text)
		//if err != nil {
		//	return
		//}
		//copy(recipientPubKeyArray[:], recipientPubKey[0:32])

		//identityKey, err := base64.StdEncoding.DecodeString(r.Keys.IdentityKey)
		//if err != nil {
		//	return
		//}
		println("pub b64:", r.Keys.Prekeys.PreKeyPublic[0].Text)
		recipientPubKey, err := base64.StdEncoding.DecodeString(r.Keys.Prekeys.PreKeyPublic[0].Text)
		if err != nil {
			return strEmpty, fmt.Errorf("omemo: failed to decode prekey for %s", recipient.Jid)
		}
		//copy(recipientPubKeyArray[:], recipientPubKey[0:32])
		//println("enc for repukey")
		////block, _ := pem.Decode(recipientPubKey)
		////if block == nil {
		////	return strEmpty, err
		////}
		//println("enc for pem")
		////pubKey, err := x509.ParsePKIXPublicKey(block.Bytes)
		//pubKey, err := x509.ParsePKIXPublicKey(recipientPubKey)
		//if err != nil {
		//	return strEmpty, err
		//}
		//println("enc for x509")
		//rsaPubKey, ok := .(*rsa.PublicKey)
		//if !ok {
		//	return strEmpty, fmt.Errorf("omemo: failed to encode prekey for %s as rsa key", recipient.Jid)
		//}
		//println("enc for rsa")
		//encryptedPayloadKey, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, rsaPubKey, payloadKey, nil)
		//if err != nil {
		//	return strEmpty, err
		//}
		//println("enc for encpaylokey")
		var sharedSecret [32]byte
		curve25519.ScalarMult(&sharedSecret, &opkb.PrivKey, (*[32]byte)(recipientPubKey))
		// curve25519.ScalarMult(&sharedSecret, &opkb.PrivKey, &recipientPubKeyArray)

		// Derive the encryption key from the shared secret
		encryptionKey := sha256.Sum256(sharedSecret[:]) // Use first 16 bytes as AES key

		// Encrypt the payload key using AES-256-GCM with the derived key
		block, err := aes.NewCipher(encryptionKey[:16])
		if err != nil {
			return "", fmt.Errorf("failed to create AES cipher for shared secret: %v", err)
		}

		aesGCM, err := cipher.NewGCM(block)
		if err != nil {
			return "", fmt.Errorf("failed to create AES-GCM for shared secret: %v", err)
		}

		encryptedPayloadKey := aesGCM.Seal(nil, nonce, payloadKey, aad)
		//payload := strings.Join([]string{
		//	fmt.Sprintf("encryptedPayloadKey:%s", base64.StdEncoding.EncodeToString(encryptedPayloadKey)),
		//	fmt.Sprintf("ciphertext:%s", base64.StdEncoding.EncodeToString(ciphertext)),
		//	fmt.Sprintf("iv:%s", base64.StdEncoding.EncodeToString(iv)),
		//}, "|")
		println("enc for concat")
		// encryptedPayloads = append(encryptedPayloads, []byte(payload)...)
		// omemoCryptMsgEncHeKey := omemoCryptMsgEncHe.CreateElement("key")
		// omemoCryptMsgEncHeKey.CreateAttr("rid", r.Rid)
		omemoCryptMsgEncHeKey2 := omemoCryptMsgEncHe.CreateElement("key")
		omemoCryptMsgEncHeKey2.CreateAttr("prekey", "true")
		omemoCryptMsgEncHeKey2.CreateAttr("rid", r.Keys.Prekeys.PreKeyPublic[0].PreKeyId)
		omemoCryptMsgEncHeKey2.CreateText(base64.StdEncoding.EncodeToString(encryptedPayloadKey))
		println("enc for end")
	}
	omemoCryptMsgEncHeIv := omemoCryptMsgEncHe.CreateElement("iv")
	omemoCryptMsgEncHeIv.CreateText(base64.StdEncoding.EncodeToString(iv))
	omemoCryptMsgEncPay := omemoCryptMsgEnc.CreateElement("payload")
	omemoCryptMsgEncPay.CreateText(base64.StdEncoding.EncodeToString(encryptedPayloads))
	omemoCryptMsgStore := omemoCryptMsg.CreateElement("store")
	omemoCryptMsgStore.CreateAttr("xmlns", nsHints)
	omemoCryptMsgBody := omemoCryptMsg.CreateElement("body")
	omemoCryptMsgBody.CreateText("This message is OMEMO encrypted but your client doesn't seem to support it.")
	omemoMsg, err = omemoCrypt.WriteToString()
	println("omenno:", omemoMsg)

	return
}

func padPKCS7(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padtext := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(data, padtext...)
}
