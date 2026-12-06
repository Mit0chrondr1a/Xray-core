package core

import (
	"bytes"
	stderrors "errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
)

type failingConfigReader struct {
	err error
}

func (r failingConfigReader) Read([]byte) (int, error) {
	return 0, r.err
}

func TestLoadConfigProtobufSizeLimit(t *testing.T) {
	previousLimit := maxProtobufConfigBytes
	maxProtobufConfigBytes = 32
	defer func() { maxProtobufConfigBytes = previousLimit }()

	valid, err := proto.Marshal(&Config{})
	if err != nil {
		t.Fatalf("failed to marshal protobuf config: %v", err)
	}
	if _, err := LoadConfig("protobuf", bytes.NewReader(valid)); err != nil {
		t.Fatalf("expected small protobuf config to pass: %v", err)
	}

	tooLarge := strings.Repeat("A", 256)
	_, err = LoadConfig("protobuf", bytes.NewReader([]byte(tooLarge)))
	if err == nil {
		t.Fatal("expected oversized protobuf config error")
	}
	if !strings.Contains(err.Error(), "too large") {
		t.Fatalf("expected size-limit error, got: %v", err)
	}

	ioErr := stderrors.New("disk read failure")
	_, err = LoadConfig("protobuf", failingConfigReader{err: ioErr})
	if err == nil {
		t.Fatal("expected I/O error from protobuf config loader")
	}
	if strings.Contains(err.Error(), "too large") {
		t.Fatalf("non-size I/O error mislabeled as too large: %v", err)
	}
	if !strings.Contains(err.Error(), ioErr.Error()) {
		t.Fatalf("expected wrapped I/O error %q, got: %v", ioErr, err)
	}
}
