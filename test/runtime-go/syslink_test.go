package hive

import (
	"crypto/tls"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// **A key set by the program is the key from then on, and is kept nowhere else.**
// Not the environment, which another program on the machine would read, and not
// `~/.hive/syslink.key`, which every other program on it does.
func TestSetKeyIsUsedAndNeverSaved(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("HIVE_SYSLINK_KEY", "from the environment")

	SyslinkSetKey(Bypass("first"))
	if got, err := clusterSecret(); err != nil || Reveal(got) != "first" {
		t.Fatalf("after setKey(first) the key is %q (%v)", Reveal(got), err)
	}
	SyslinkSetKey(Bypass("second"))
	if got, err := clusterSecret(); err != nil || Reveal(got) != "second" {
		t.Fatalf("after setKey(second) the key is %q (%v)", Reveal(got), err)
	}

	if _, err := os.Stat(filepath.Join(home, ".hive", "syslink.key")); !os.IsNotExist(err) {
		t.Fatalf("a key file was written: %v", err)
	}
	if os.Getenv("HIVE_SYSLINK_KEY") != "from the environment" {
		t.Fatalf("the environment was changed")
	}
}

// **A relay holding the nodes' own certificate keys cannot pass a proof on.** In
// one process every node has the same certificate, so a proof over certificates
// alone would be relayed here.
func TestAProofCannotBeRelayed(t *testing.T) {
	SyslinkSetKey(Bypass("relayed"))
	nodeMu.Lock()
	was := selfEndpoint
	selfEndpoint = "127.0.0.1:1"
	nodeMu.Unlock()
	defer func() {
		nodeMu.Lock()
		selfEndpoint = was
		nodeMu.Unlock()
	}()
	cert, err := ephemeralCert()
	if err != nil {
		t.Fatal(err)
	}

	node, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS(cert))
	if err != nil {
		t.Fatal(err)
	}
	defer node.Close()
	refused := make(chan error, 2)
	go func() {
		for {
			c, err := node.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, err := handshakeResponder(c.(*tls.Conn))
				refused <- err
			}()
		}
	}()

	direct, err := tls.Dial("tcp", node.Addr().String(), clientTLS(cert))
	if err != nil {
		t.Fatal(err)
	}
	defer direct.Close()
	if _, err := handshakeInitiator(direct); err != nil {
		t.Fatalf("a direct connection was turned away: %v", err)
	}
	if err := <-refused; err != nil {
		t.Fatalf("the node turned a direct connection away: %v", err)
	}
	if got := direct.ConnectionState().CurveID; got != tls.X25519MLKEM768 {
		t.Fatalf("the key exchange was %v, not X25519MLKEM768", got)
	}

	relay, err := tls.Listen("tcp", "127.0.0.1:0", serverTLS(cert))
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	go func() {
		in, err := relay.Accept()
		if err != nil {
			return
		}
		defer in.Close()
		out, err := tls.Dial("tcp", node.Addr().String(), clientTLS(cert))
		if err != nil {
			return
		}
		defer out.Close()
		go io.Copy(out, in)
		io.Copy(in, out)
	}()

	relayed, err := tls.Dial("tcp", relay.Addr().String(), clientTLS(cert))
	if err != nil {
		t.Fatal(err)
	}
	defer relayed.Close()
	if _, err := handshakeInitiator(relayed); err == nil {
		t.Fatalf("a proof relayed between two sessions was accepted")
	}
	if err := <-refused; err == nil || err.Error() != "the caller could not prove it shares this cluster's key" {
		t.Fatalf("the node answered the relayed proof with %v", err)
	}
}

func TestAnEmptyKeyIsRefused(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatalf("setKey(\"\") was accepted")
		}
	}()
	SyslinkSetKey(Bypass(""))
}
