package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
)

func randomBytes(length int) []byte {
	bytes := make([]byte, length)
	_, err := rand.Read(bytes)
	if err != nil {
		panic(err)
	}
	return bytes
}

func readBytesFromStream(stream io.Reader) ([]byte, error) {
	var length uint32
	if err := binary.Read(stream, binary.LittleEndian, &length); err != nil {
		return nil, fmt.Errorf("failed to read length: %v", err)
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(stream, data); err != nil {
		return nil, fmt.Errorf("failed to read %d bytes: %v", length, err)
	}
	return data, nil
}

func writeBytesToStream(stream io.Writer, data []byte) error {
	length := uint32(len(data))
	if err := binary.Write(stream, binary.LittleEndian, length); err != nil {
		return fmt.Errorf("failed to write length: %v", err)
	}
	if _, err := stream.Write(data); err != nil {
		return fmt.Errorf("failed to write data: %v", err)
	}
	return nil
}
