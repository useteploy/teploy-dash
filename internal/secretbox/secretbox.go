// Package secretbox encrypts Dash's stored secrets (the Observe service
// token, alert channel tokens, push monitor tokens) at rest with AES-256-GCM.
//
// The master key is 32 random bytes in <data dir>/secret.key (0600),
// generated on first run. A sealed value is text:
//
//	tdenc1:<key id>:<base64url(nonce || ciphertext+tag)>
//
// where the key id is the first 8 hex characters of SHA-256(key), so a value
// names the key that opens it and a later rotation can keep old keys around.
// Each value is bound to a purpose string (GCM additional data): a ciphertext
// copied into a different field does not open there.
//
// Open passes a value without the prefix through unchanged: secrets written
// before encryption existed are still read, and the next write of that
// record seals them.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// Prefix marks a sealed value.
const Prefix = "tdenc1:"

// KeyFileName is the master key's file name inside the data directory.
const KeyFileName = "secret.key"

const keyLen = 32

// Keyring holds the active key and every key that may still open old values.
type Keyring struct {
	activeID string
	aeads    map[string]cipher.AEAD
}

var (
	mu      sync.RWMutex
	current *Keyring
)

// Init loads the master key from dataDir, generating it on first run, and
// makes it the process keyring. Startup must fail on an error: running on
// without the key would either write plaintext or lose every sealed secret.
func Init(dataDir string) error {
	k, err := LoadOrCreate(filepath.Join(dataDir, KeyFileName))
	if err != nil {
		return err
	}
	mu.Lock()
	current = k
	mu.Unlock()
	return nil
}

// SetForTest installs k as the process keyring (nil resets it).
func SetForTest(k *Keyring) {
	mu.Lock()
	current = k
	mu.Unlock()
}

// ring returns the process keyring. Without Init (unit tests of packages that
// store secrets) it is an ephemeral in-memory key: values still round-trip
// inside the process, and nothing is ever written in plaintext.
func ring() *Keyring {
	mu.RLock()
	k := current
	mu.RUnlock()
	if k != nil {
		return k
	}
	mu.Lock()
	defer mu.Unlock()
	if current == nil {
		var raw [keyLen]byte
		if _, err := rand.Read(raw[:]); err != nil {
			panic("secretbox: crypto/rand failed: " + err.Error())
		}
		k, err := New(raw[:])
		if err != nil {
			panic("secretbox: " + err.Error())
		}
		current = k
	}
	return current
}

// New returns a keyring with one key.
func New(key []byte) (*Keyring, error) {
	if len(key) != keyLen {
		return nil, fmt.Errorf("secretbox: master key must be %d bytes, got %d", keyLen, len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	id := keyID(key)
	return &Keyring{activeID: id, aeads: map[string]cipher.AEAD{id: aead}}, nil
}

func keyID(key []byte) string {
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:4])
}

// LoadOrCreate reads the key file at path, creating it (0600) when absent.
// The file holds the key as hex on one line. Creation links a fully written
// temporary file into place, so a crash never leaves a half-written key and
// a concurrent creator loses cleanly instead of overwriting.
func LoadOrCreate(path string) (*Keyring, error) {
	if k, err := load(path); err == nil || !errors.Is(err, fs.ErrNotExist) {
		return k, err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("secretbox: create %s: %w", dir, err)
	}
	var raw [keyLen]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, fmt.Errorf("secretbox: generate master key: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".secret-key-*")
	if err != nil {
		return nil, fmt.Errorf("secretbox: write master key: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("secretbox: write master key: %w", err)
	}
	if _, err := tmp.WriteString(hex.EncodeToString(raw[:]) + "\n"); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("secretbox: write master key: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return nil, fmt.Errorf("secretbox: write master key: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, fmt.Errorf("secretbox: write master key: %w", err)
	}
	if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return load(path)
		}
		return nil, fmt.Errorf("secretbox: install master key: %w", err)
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	log.Printf("secretbox: generated a new master key at %s; back it up with the data directory", path)
	return New(raw[:])
}

func load(path string) (*Keyring, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0600); err != nil {
			return nil, fmt.Errorf("secretbox: %s is readable by other users and could not be made 0600: %w", path, err)
		}
		log.Printf("secretbox: %s was readable by other users; set it to 0600", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(raw) != keyLen {
		return nil, fmt.Errorf("secretbox: %s is not a %d-byte hex master key", path, keyLen)
	}
	return New(raw)
}

// IsSealed reports whether v is a sealed value.
func IsSealed(v string) bool { return strings.HasPrefix(v, Prefix) }

// Seal encrypts plaintext for purpose with the process keyring. The empty
// string stays empty (an unset secret is not a secret).
func Seal(purpose, plaintext string) (string, error) { return ring().Seal(purpose, plaintext) }

// Open decrypts a sealed value for purpose with the process keyring. A value
// without the prefix is a legacy plaintext and is returned unchanged.
func Open(purpose, value string) (string, error) { return ring().Open(purpose, value) }

// Seal encrypts plaintext for purpose with the active key.
func (k *Keyring) Seal(purpose, plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	aead := k.aeads[k.activeID]
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plaintext)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return "", fmt.Errorf("secretbox: nonce: %w", err)
	}
	sealed := aead.Seal(nonce, nonce, []byte(plaintext), []byte(purpose))
	return Prefix + k.activeID + ":" + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Open decrypts a sealed value for purpose; legacy plaintext passes through.
func (k *Keyring) Open(purpose, value string) (string, error) {
	if !IsSealed(value) {
		return value, nil
	}
	rest := strings.TrimPrefix(value, Prefix)
	id, body, ok := strings.Cut(rest, ":")
	if !ok {
		return "", errors.New("secretbox: malformed sealed value")
	}
	aead, ok := k.aeads[id]
	if !ok {
		return "", fmt.Errorf("secretbox: sealed with key %s, which this Dash does not have (was %s replaced?)", id, KeyFileName)
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || len(raw) < aead.NonceSize()+aead.Overhead() {
		return "", errors.New("secretbox: malformed sealed value")
	}
	plain, err := aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(purpose))
	if err != nil {
		return "", errors.New("secretbox: sealed value does not open with this key (tampered, or copied from another field)")
	}
	return string(plain), nil
}
