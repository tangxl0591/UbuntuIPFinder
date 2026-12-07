package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

const addressLimit = 4096

type device struct {
	KeyType     string
	Fingerprint string
	LastIP      string
}

type settings struct {
	Port         int
	Workers      int
	TimeoutMS    int
	StopOnMatch  bool
	PreferLastIP bool
}

var hostKeyCaptured = errors.New("SSH host key captured")

var keyAlgorithms = map[string][]string{
	"ED25519": {ssh.KeyAlgoED25519},
	"RSA":     {ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
	"P-256":   {ssh.KeyAlgoECDSA256},
	"P-384":   {ssh.KeyAlgoECDSA384},
	"P-521":   {ssh.KeyAlgoECDSA521},
}

func validFingerprint(value string) bool {
	digest, ok := strings.CutPrefix(value, "SHA256:")
	if !ok {
		return false
	}
	decoded, err := base64.RawStdEncoding.Strict().DecodeString(digest)
	return err == nil && len(decoded) == 32 && base64.RawStdEncoding.EncodeToString(decoded) == digest
}

func ipv4Number(value string) (uint64, error) {
	ip, err := netip.ParseAddr(strings.TrimSpace(value))
	if err != nil || !ip.Is4() {
		return 0, fmt.Errorf("无效 IPv4 地址 %q", value)
	}
	raw := ip.As4()
	return uint64(binary.BigEndian.Uint32(raw[:])), nil
}

func addressBounds(value string) (uint64, uint64, error) {
	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		if err != nil || !prefix.Addr().Is4() {
			return 0, 0, fmt.Errorf("无效 IPv4 CIDR %q", value)
		}
		raw := prefix.Masked().Addr().As4()
		start := uint64(binary.BigEndian.Uint32(raw[:]))
		end := start + (uint64(1) << (32 - prefix.Bits())) - 1
		if prefix.Bits() < 31 {
			start++
			end--
		}
		return start, end, nil
	}
	first, last, hasRange := strings.Cut(value, "-")
	start, err := ipv4Number(first)
	if err != nil || !hasRange {
		return start, start, err
	}
	end, err := ipv4Number(last)
	if err == nil && end < start {
		err = fmt.Errorf("结束地址早于起始地址 %q", value)
	}
	return start, end, err
}

func parseAddresses(input string) ([]netip.Addr, error) {
	var addresses []netip.Addr
	seen := make(map[uint64]struct{})
	for _, line := range strings.Split(input, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		start, end, err := addressBounds(line)
		if err != nil {
			return nil, err
		}
		if end-start+1 > addressLimit {
			return nil, fmt.Errorf("最多允许 %d 个 IPv4 地址", addressLimit)
		}
		for n := start; n <= end; n++ {
			if _, exists := seen[n]; exists {
				continue
			}
			if len(addresses) == addressLimit {
				return nil, fmt.Errorf("最多允许 %d 个 IPv4 地址", addressLimit)
			}
			seen[n] = struct{}{}
			var raw [4]byte
			binary.BigEndian.PutUint32(raw[:], uint32(n))
			addresses = append(addresses, netip.AddrFrom4(raw))
		}
	}
	if len(addresses) == 0 {
		return nil, errors.New("请输入待查找的 IPv4 地址或网段")
	}
	return addresses, nil
}

type probeResult struct {
	IP          string    `json:"ip"`
	Fingerprint string    `json:"fingerprint"`
	KeyType     string    `json:"key_type"`
	CheckedAt   time.Time `json:"checked_at"`
	Status      string    `json:"status"`
}

func probe(ctx context.Context, ip netip.Addr, cfg settings, target device) probeResult {
	ctx, cancel := context.WithTimeout(ctx, time.Duration(cfg.TimeoutMS)*time.Millisecond)
	defer cancel()
	result := probeResult{IP: ip.String(), Status: "SSH 握手失败"}
	address := net.JoinHostPort(result.IP, strconv.Itoa(cfg.Port))
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", address)
	if err == nil {
		defer conn.Close()
		deadline, _ := ctx.Deadline()
		err = conn.SetDeadline(deadline)
		if err == nil {
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
			client, _, _, handshakeErr := ssh.NewClientConn(conn, address, &ssh.ClientConfig{
				HostKeyAlgorithms: keyAlgorithms[target.KeyType],
				HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
					result.Fingerprint = ssh.FingerprintSHA256(key)
					result.KeyType = key.Type()
					return hostKeyCaptured
				},
			})
			if client != nil {
				_ = client.Close()
			}
			err = handshakeErr
		}
	} else {
		result.Status = "TCP 连接失败"
	}
	result.CheckedAt = time.Now()
	var netErr net.Error
	switch {
	case errors.Is(err, hostKeyCaptured):
		result.Status = "指纹不同"
		if result.Fingerprint == target.Fingerprint {
			result.Status = "匹配"
		}
	case errors.Is(ctx.Err(), context.Canceled):
		result.Status = "已取消"
	case errors.Is(ctx.Err(), context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout()):
		result.Status = "超时"
	case errors.Is(err, syscall.ECONNREFUSED) ||
		(runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(10061))):
		result.Status = "拒绝连接"
	}
	return result
}

func scan(ctx context.Context, addresses []netip.Addr, cfg settings, target device, out chan<- probeResult) {
	defer close(out)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if cfg.PreferLastIP {
		for i, ip := range addresses {
			if ip.String() != target.LastIP {
				continue
			}
			result := probe(ctx, ip, cfg, target)
			if result.Status != "已取消" {
				out <- result
			}
			if ctx.Err() != nil || (cfg.StopOnMatch && result.Status == "匹配") {
				return
			}
			addresses = append(addresses[:i], addresses[i+1:]...)
			break
		}
	}
	jobs := make(chan netip.Addr, len(addresses))
	for _, ip := range addresses {
		jobs <- ip
	}
	close(jobs)
	var workers sync.WaitGroup
	for range min(cfg.Workers, len(addresses)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					return
				}
				result := probe(ctx, ip, cfg, target)
				if result.Status == "已取消" {
					return
				}
				out <- result
				if cfg.StopOnMatch && result.Status == "匹配" {
					cancel()
					return
				}
			}
		}()
	}
	workers.Wait()
}
