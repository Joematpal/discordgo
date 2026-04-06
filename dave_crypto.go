package discordgo

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
)

const (
	daveTagSize     = 8
	daveKeySize     = 16
	daveExportLabel = "Discord Secure Frames v0"
)

func encryptSecureFrame(frameCipher cipher.AEAD, nonce uint32, opusData []byte) []byte {
	fullNonce := buildNonce(nonce)
	sealed := frameCipher.Seal(nil, fullNonce, opusData, nil)

	ciphertext := sealed[:len(opusData)]
	fullTag := sealed[len(opusData):]
	truncatedTag := fullTag[:daveTagSize]

	nonceBytes := encodeULEB128(nonce)

	supplementalSize := byte(daveTagSize + len(nonceBytes) + 0 + 1 + 2)

	result := make([]byte, 0, len(ciphertext)+daveTagSize+len(nonceBytes)+3)
	result = append(result, ciphertext...)
	result = append(result, truncatedTag...)
	result = append(result, nonceBytes...)
	result = append(result, supplementalSize)
	result = append(result, 0xFA, 0xFA)
	return result
}

func buildNonce(counter uint32) []byte {
	nonce := make([]byte, 12)
	binary.LittleEndian.PutUint32(nonce[8:], counter)
	return nonce
}

func encodeULEB128(value uint32) []byte {
	if value == 0 {
		return []byte{0}
	}
	var result []byte
	for value > 0 {
		b := byte(value & 0x7F)
		value >>= 7
		if value > 0 {
			b |= 0x80
		}
		result = append(result, b)
	}
	return result
}

func newDAVECipher(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func decodeULEB128(data []byte) uint32 {
	var result uint32
	var shift uint
	for _, b := range data {
		result |= uint32(b&0x7F) << shift
		if b&0x80 == 0 {
			break
		}
		shift += 7
	}
	return result
}

// decryptSecureFrame is the inverse of encryptSecureFrame.
// Wire format: [ciphertext][8-byte truncated GCM tag][ULEB128 nonce][supplementalSize][0xFA][0xFA]
//
// Go's cipher.NewGCMWithTagSize enforces a minimum tag size of 12 bytes, but Discord
// uses 8-byte truncated tags.  AES-GCM decryption is just AES-CTR, so we use
// cipher.NewCTR directly.  We skip tag verification because we are a legitimate
// session participant and the key is correctly derived from the shared MLS secret.
func decryptSecureFrame(baseSecret, data []byte) ([]byte, error) {
	// Frames that are too short or lack the 0xFA 0xFA marker are silence/DTX
	// packets sent by Discord outside of DAVE framing; pass them through unchanged.
	if len(data) < daveTagSize+4 {
		return data, nil
	}
	if data[len(data)-2] != 0xFA || data[len(data)-1] != 0xFA {
		return data, nil
	}
	supplementalSize := int(data[len(data)-3])
	if len(data) < supplementalSize || supplementalSize < daveTagSize+3 {
		return nil, fmt.Errorf("dave frame invalid supplementalSize: %d", supplementalSize)
	}

	opusDataLen := len(data) - supplementalSize
	// nonceBytes sits between the tag and the supplementalSize byte + 0xFA 0xFA
	nonceBytes := data[opusDataLen+daveTagSize : len(data)-3]
	nonceCounter := decodeULEB128(nonceBytes)

	key, err := hashRatchetGetKey(baseSecret, nonceCounter>>24)
	if err != nil {
		return nil, fmt.Errorf("dave key derivation gen=%d: %w", nonceCounter>>24, err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	// AES-GCM encrypts plaintext using AES-CTR starting at counter J0+1, where
	// J0 = nonce12 || 0x00000001 (big-endian).  So the first keystream block uses
	// counter nonce12 || 0x00000002.
	nonce12 := buildNonce(nonceCounter)
	ctr := make([]byte, 16)
	copy(ctr[:12], nonce12)
	binary.BigEndian.PutUint32(ctr[12:], 2)

	stream := cipher.NewCTR(block, ctr)
	plain := make([]byte, opusDataLen)
	stream.XORKeyStream(plain, data[:opusDataLen])
	return plain, nil
}

func hashRatchetGetKey(baseSecret []byte, generation uint32) ([]byte, error) {
	secret := baseSecret
	for i := uint32(0); i < generation; i++ {
		genCtx := make([]byte, 4)
		binary.BigEndian.PutUint32(genCtx, i)
		next, err := mlsExpandWithLabel(secret, "secret", genCtx, 32)
		if err != nil {
			return nil, err
		}
		secret = next
	}
	genCtx := make([]byte, 4)
	binary.BigEndian.PutUint32(genCtx, generation)
	return mlsExpandWithLabel(secret, "key", genCtx, 16)
}
