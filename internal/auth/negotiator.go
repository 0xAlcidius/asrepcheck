package auth

import (
	"encoding/binary"
	"fmt"

	"github.com/Azure/go-ntlmssp"
)

const (
	flagUnicode      = 0x00000001
	flagNTLM         = 0x00000200
	flagAnonymous    = 0x00000800
	flagAlwaysSign   = 0x00008000
	flagExtSessSec   = 0x00080000
	authHeaderLen    = 64
	NtLmAuthenticate = 0x00000003
)

type Negotiator struct{}

func (Negotiator) Negotiate(domain, workstation string) ([]byte, error) {
	msg, err := ntlmssp.NewNegotiateMessage(domain, workstation)
	if err != nil {
		return nil, fmt.Errorf("build negotiate: %w", err)
	}
	return msg, nil
}

func (Negotiator) ChallengeResponse(challenge []byte, _ string, _ string) ([]byte, error) {
	return anonymousAuthenticate(challenge)
}

func anonymousAuthenticate(_ []byte) ([]byte, error) {
	flags := uint32(flagUnicode | flagNTLM | flagAlwaysSign | flagExtSessSec | flagAnonymous)

	buf := make([]byte, 65)

	copy(buf[0:8], []byte("NTLMSSP\x00"))                      // Signature
	binary.LittleEndian.PutUint32(buf[8:12], NtLmAuthenticate) // Message Type
	binary.LittleEndian.PutUint16(buf[12:14], uint16(1))       //	Challenge Response
	binary.LittleEndian.PutUint16(buf[14:16], uint16(1))       //	Challenge Response
	binary.LittleEndian.PutUint32(buf[16:20], uint32(64))      //	Challenge Response
	binary.LittleEndian.PutUint32(buf[60:64], flags)

	copy(buf[authHeaderLen:], []byte{0x00})
	return buf, nil
}
