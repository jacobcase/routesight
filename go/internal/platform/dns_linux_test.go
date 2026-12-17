//go:build linux

package platform

import (
	"bytes"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func FuzzDNSResponseParse(f *testing.F) {
	f.Add([]byte{0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	qname := dnsmessage.MustNewName("example.com.")
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseDNSResponse(data, 0x1234, qname, dnsmessage.TypeA)
	})
}

func FuzzResolvConfParse(f *testing.F) {
	f.Add([]byte("nameserver 1.1.1.1\nsearch corp.local\noptions ndots:2 timeout:3 attempts:2\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = ParseResolvConf(bytes.NewReader(data))
	})
}

func FuzzHostsFileParse(f *testing.F) {
	f.Add([]byte("127.0.0.1 localhost\n::1 ip6-localhost\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = ParseHostsFile(bytes.NewReader(data))
	})
}
