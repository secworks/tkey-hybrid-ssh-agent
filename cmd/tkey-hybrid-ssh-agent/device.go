package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	tk "github.com/tillitis/tkeyclient"
)

type command struct {
	code byte
	size tk.CmdLen
}

func (c command) Code() byte            { return c.code }
func (c command) CmdLen() tk.CmdLen     { return c.size }
func (c command) Endpoint() tk.Endpoint { return tk.DestApp }
func (c command) String() string        { return fmt.Sprintf("app command %#x", c.code) }

var (
	getKey      = command{0x01, tk.CmdLen1}
	keyReply    = command{0x02, tk.CmdLen128}
	setSize     = command{0x03, tk.CmdLen32}
	sizeReply   = command{0x04, tk.CmdLen4}
	loadData    = command{0x05, tk.CmdLen128}
	loadReply   = command{0x06, tk.CmdLen4}
	getSig      = command{0x07, tk.CmdLen1}
	sigReply    = command{0x08, tk.CmdLen128}
	getIdentity = command{0x09, tk.CmdLen1}
	idReply     = command{0x0a, tk.CmdLen32}
)

const (
	appID          = "tk1 hy87"
	appVersion     = 1
	statusOK       = 0
	requestIDCount = 4
)

type device struct {
	key *tk.TillitisKey
	id  int
}

func (d *device) send(cmd command, input []byte) error {
	d.id = (d.id + 1) % requestIDCount
	frame, err := tk.NewFrameBuf(cmd, d.id)
	if err != nil {
		return fmt.Errorf("create %s: %w", cmd, err)
	}
	if len(input) > len(frame)-2 {
		return fmt.Errorf("input does not fit %s", cmd)
	}
	copy(frame[2:], input)
	if err := d.key.Write(frame); err != nil {
		return fmt.Errorf("send %s: %w", cmd, err)
	}
	return nil
}

func (d *device) read(cmd command) ([]byte, error) {
	frame, _, err := d.key.ReadFrame(cmd, d.id)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", cmd, err)
	}
	return frame[2:], nil
}

func (d *device) checkIdentity() error {
	if err := d.send(getIdentity, nil); err != nil {
		return err
	}
	reply, err := d.read(idReply)
	if err != nil {
		return err
	}
	if !bytes.Equal(reply[:len(appID)], []byte(appID)) ||
		binary.LittleEndian.Uint32(reply[len(appID):]) != appVersion {
		return errors.New("unexpected device app; reconnect the TKey to enter loader mode")
	}
	return nil
}

// readChunks joins fixed-size reply frames and drops padding in the last frame.
func (d *device) readChunks(cmd command, length int, hasStatus bool) ([]byte, error) {
	output := make([]byte, 0, length)
	for len(output) < length {
		payload, err := d.read(cmd)
		if err != nil {
			return nil, err
		}
		if hasStatus {
			if payload[0] != statusOK {
				return nil, errors.New("TKey rejected signing (touch timeout or signing failure)")
			}
			payload = payload[1:]
		}
		output = append(output, payload[:min(len(payload), length-len(output))]...)
	}
	return output, nil
}

func (d *device) publicKey() ([]byte, error) {
	if err := d.send(getKey, nil); err != nil {
		return nil, err
	}
	return d.readChunks(keyReply, publicKeySize, false)
}

func (d *device) sendWithStatus(cmd, reply command, input []byte) error {
	if err := d.send(cmd, input); err != nil {
		return err
	}
	payload, err := d.read(reply)
	if err != nil {
		return err
	}
	if payload[0] != statusOK {
		return fmt.Errorf("TKey rejected %s", cmd)
	}
	return nil
}

func (d *device) sign(input []byte, status io.Writer) ([]byte, error) {
	size := binary.LittleEndian.AppendUint32(nil, uint32(len(input)))
	if err := d.sendWithStatus(setSize, sizeReply, size); err != nil {
		return nil, err
	}
	if err := d.sendWithStatus(loadData, loadReply, input); err != nil {
		return nil, err
	}
	if err := d.send(getSig, nil); err != nil {
		return nil, err
	}
	fmt.Fprintln(status, "Touch the TKey when it flashes green.")
	return d.readChunks(sigReply, rawSignatureSize, true)
}
