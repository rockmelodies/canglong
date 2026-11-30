package model

import (
	"crypto/rand"
	"encoding/hex"
	"time"
)

func Now() string {
	return time.Now().Format(time.RFC3339)
}

func NewID(prefix string) string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return prefix + hex.EncodeToString([]byte(time.Now().Format("150405.000")))
	}
	return prefix + hex.EncodeToString(b[:])
}
