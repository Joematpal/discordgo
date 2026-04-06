# DAVE Receive-Side Decryption

The fork implements DAVE *send* only. Inbound packets are transport-AEAD decrypted by
`opusReceiver` but are still E2E-encrypted at the DAVE layer, so `OpusRecv` delivers
ciphertext that the Opus decoder rejects as a "corrupted stream".

## Changes needed

### 1. `dave_crypto.go` — add `decryptSecureFrame`

The encrypted wire format produced by `encryptSecureFrame` is:
```
[ciphertext (len == plaintext len)] [8-byte truncated GCM tag] [ULEB128 nonce] [supplementalSize byte] [0xFA 0xFA]
```
Add the inverse:
- Parse the trailer to recover `nonce` (ULEB128 → uint32) and `truncatedTag`.
- Derive the generation key: `hashRatchetGetKey(baseSecret, nonce>>24)`.
- Decrypt with `cipher.NewGCMWithTagSize(block, daveTagSize)` (8-byte tag).
- Return plaintext or an error.

Also add `decodeULEB128([]byte) uint32` helper (inverse of `encodeULEB128`).

### 2. `dave.go` — add `DecryptFrame` to `DAVESession`

```go
func (d *DAVESession) DecryptFrame(userID string, data []byte) ([]byte, error)
```
- Guard: if `!d.active || d.exporterSecret == nil` return `data, nil` (pass-through when DAVE not active).
- Derive `baseSecret` the same way `deriveSenderKeyLocked` does — `mlsExport(exporterSecret, daveExportLabel, context=LE64(userIDNum), daveKeySize)`.
- Call `decryptSecureFrame(baseSecret, data)`.

### 3. `voice.go` — track SSRC→userID, decrypt in `opusReceiver`

- Add `ssrcToUser map[uint32]string` field to `VoiceConnection` (protected by the existing `sync.RWMutex`).
- In the `VoiceSpeakingUpdate` handler (`case 5:` in `onVoiceEvent`) populate the map.
- In `opusReceiver`, after `p.Opus = plain`, if `v.dave != nil && v.dave.IsActive()`:
  - Look up `userID` from `v.ssrcToUser[p.SSRC]`.
  - Call `v.dave.DecryptFrame(userID, p.Opus)` and replace `p.Opus` with the result.
  - On error, skip the packet (`continue`).

## Result

After these changes every packet in `OpusRecv` will be a fully-decrypted Opus frame,
and the consumer never needs to know about DAVE at all.
