// Records DNP3 traffic for keycensus's tests (tests/integration/dnp3_check.py): three outstations and a
// master over TCP, with and without Secure Authentication v5, using github.com/cB-Sigma/dnp3.
package main

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/cB-Sigma/dnp3"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type handler struct{}

func (handler) Control(context.Context, dnp3.ControlRequest) uint8        { return 0 }
func (handler) DataSetControl(context.Context, dnp3.DataSetControl) uint8 { return 0 }
func (handler) Restart(context.Context, bool) time.Duration               { return 0 }
func (handler) Activate(context.Context, [][]byte) dnp3.ActivateStatus    { return dnp3.ActivateStatus{} }
func (handler) Application(context.Context, byte, [][]byte) dnp3.IIN      { var i dnp3.IIN; return i }
func (handler) TimeSet(time.Time)                                         {}
func (handler) DataSetWritten(context.Context, dnp3.DataSet)              {}

func outstation(ctx context.Context, addr string, auth *dnp3.OutstationAuth) {
	db := dnp3.NewPointDB()
	must(db.Define(dnp3.DBPoint{Type: "binary", Index: 0, Class0: true, Class: 1}))
	must(db.Define(dnp3.DBPoint{Type: "analog", Index: 0, Class0: true, Class: 2}))
	must(db.Define(dnp3.DBPoint{Type: "binary-output", Index: 0, Class0: true}))
	_, _ = db.Update(ctx, "analog", 0, 230.5, nil, 0x01, time.Now())
	a := dnp3.NewAssociation(dnp3.OutstationConfig{Address: 10, Master: 1, DB: db, Auth: auth, Handler: handler{},
		ConfirmTimeout: 300 * time.Millisecond, SelectTimeout: 2 * time.Second})
	n := &dnp3.OutstationNet{KeepAlive: time.Minute}
	n.Add(a)
	go a.Run(ctx)
	ln, err := net.Listen("tcp", addr)
	must(err)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go n.ServeStream(ctx, c)
		}
	}()
}

// read class 0, then direct-operate a latch-on of binary output 0 (a critical request under SA)
func master(ctx context.Context, url string, auth *dnp3.Auth, aggressive bool) {
	m, err := dnp3.Dial(ctx, dnp3.MasterConfig{URL: url, MasterAddress: 1, OutstationAddress: 10,
		Timeout: 3 * time.Second, Auth: auth})
	must(err)
	defer m.Close()
	if auth != nil {
		must(m.ChangeSessionKeys(ctx))
	}
	_, err = m.Request(ctx, 0x01, []byte{0x3C, 0x01, 0x06})
	must(err)
	crob := []byte{0x0C, 0x01, 0x17, 0x01, 0x00, 0x03, 0x01, 0x64, 0, 0, 0, 0x64, 0, 0, 0, 0x00}
	_, err = m.Request(ctx, 0x05, crob)
	must(err)
	if aggressive {
		_, err = m.Request(ctx, 0x05, crob) // the second goes in aggressive mode
		must(err)
	}
}

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	host := os.Args[1]
	key16, _ := hex.DecodeString("00112233445566778899aabbccddeeff")
	key32, _ := hex.DecodeString("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
	user := func(k []byte) []dnp3.OutstationUser {
		return []dnp3.OutstationUser{{Number: 1, Name: "Common", UpdateKey: k, Role: dnp3.RoleSingleUser}}
	}
	plainOst, err := dnp3.NewOutstationAuth(dnp3.OutstationAuthConfig{MAL: 4, Users: user(key32), Name: "rtu-a"})
	must(err)
	weakOst, err := dnp3.NewOutstationAuth(dnp3.OutstationAuthConfig{MAL: 2, Users: user(key16), Name: "rtu-b"})
	must(err)
	if os.Args[2] == "outstations" {
		outstation(ctx, host+":20000", nil)
		outstation(ctx, host+":20001", plainOst)
		outstation(ctx, host+":20002", weakOst)
		time.Sleep(20 * time.Second)
		return
	}
	master(ctx, "tcp://"+host+":20000", nil, false)
	a, err := dnp3.NewAuth(&dnp3.AuthConfig{User: 1, UpdateKey: key32, MAC: dnp3.MACByName("hmac-sha256-16")})
	must(err)
	master(ctx, "tcp://"+host+":20001", a, false)
	b, err := dnp3.NewAuth(&dnp3.AuthConfig{User: 1, UpdateKey: key16, MAC: dnp3.MACByName("hmac-sha1-10"),
		AggressiveMode: true})
	must(err)
	master(ctx, "tcp://"+host+":20002", b, true)
	fmt.Println("done")
}
