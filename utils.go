package main

import (
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"github.com/cisco/go-mls"
	"io"
	"math"
	"reflect"
)

func sliceHasBooleans(slice interface{}) bool {
	// Get the reflection value of the slice
	v := reflect.ValueOf(slice)

	// Ensure it's a slice
	if v.Kind() != reflect.Slice {
		fmt.Println("Provided value is not a slice")
		return false
	}

	// Iterate over each element in the slice
	for i := 0; i < v.Len(); i++ {
		elem := v.Index(i) // Get the element

		// Check if the element is a boolean
		if elem.Kind() == reflect.Bool {
			return true
		}
	}

	// No booleans found
	return false
}

// A wrapper struct for quic messages with a header
type QUICMsg struct {
	// Length-prefixed slice to be marshaled
	KeyID uint8
	Nonce []byte  `tls:"head=1"`
	AAD   []byte  `tls:"head=1"`
	Ctxt  []uint8 `tls:"head=1"` // "head=1" means the length prefix has a size of 1 byte
}

type KeyList struct {
	exporterKey []byte `tls:"head=1"`
}

type CommitOK struct {
	Value uint8 `tls:"varint"`
}

type wrappedNewCredentials struct {
	NewCredentials map[mls.LeafIndex]uint8 `tls:"head=1"` // Add a valid header length
}

type NewCommits struct {
	CommitNew []*mls.MLSPlaintext `tls:"head=4"`
}

type NewUpdates struct {
	UpdateNew []*mls.MLSPlaintext `tls:"head=4"`
}

// Conversion Functions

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

func readBytesFromStreamLong(stream io.Reader) ([]byte, error) {
	var length uint64
	if err := binary.Read(stream, binary.LittleEndian, &length); err != nil {
		fmt.Printf("Read length: %d\n", length)
		return nil, fmt.Errorf("failed to read length: %v", err)
	}
	fmt.Printf("Read length: %d\n", length)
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

func stdDev(times []float64) float64 {
	var sum, mean, sd float64
	n := float64(len(times))

	for _, t := range times {
		sum += t
	}
	mean = sum / n

	for _, t := range times {
		sd += (t - mean) * (t - mean)
	}
	return math.Sqrt(sd / n)
}

func avg(values []float64) float64 {
	var sum float64
	for _, v := range values {
		sum += v
	}
	return sum / float64(len(values))
}

//func saveToFile(filename string, states []mls.State) error {
//	// Use `syntax.Marshal` to serialize the `states` slice into binary format
//	data, err := syntax.Marshal(states)
//	if err != nil {
//		return fmt.Errorf("failed to marshal states: %v", err)
//	}
//
//	// Write the binary data to the file
//	err = os.WriteFile(filename, data, 0666)
//	if err != nil {
//		return fmt.Errorf("failed to write file: %v", err)
//	}
//
//	fmt.Printf("Data successfully written to file: %s\n", filename)
//	return nil
//}

//func saveToFile(filename string, states []mls.State) error {
//	// Open or create the file for writing
//	file, err := os.Create(filename)
//	if err != nil {
//		return fmt.Errorf("failed to create file: %v", err)
//	}
//	defer file.Close()
//
//	// Iterate through each State in the slice
//	for _, state := range states {
//		// Step 1: Transform `NewCredentials` (map[LeafIndex]bool) → map[LeafIndex]uint8
//		newCredentialsUint8 := make(map[mls.LeafIndex]uint8)
//		for k, v := range state.NewCredentials {
//			if v {
//				newCredentialsUint8[k] = 1 // true → 1
//			} else {
//				newCredentialsUint8[k] = 0 // false → 0
//			}
//		}
//
//		// Step 2: Use the `wrappedNewCredentials` to serialize this field
//		newCredentialsWrapper := wrappedNewCredentials{
//			NewCredentials: newCredentialsUint8,
//		}
//
//		newCredentialsData, err := syntax.Marshal(newCredentialsWrapper)
//		if err != nil {
//
//			return fmt.Errorf("failed to marshal NewCredentials: %v", err)
//		}
//
//		partialState := stateWithoutNewCredentials{
//			GroupID: state.GroupID,
//			// Add other fields of `State` here as necessary...
//		}
//		// Step 3: Serialize the main struct without the `NewCredentials` field
//		transformedState := state
//		transformedState.NewCredentials = nil // Nullify to avoid issues
//		stateData, err := syntax.Marshal(transformedState)
//		if err != nil {
//			fmt.Printf("var6 = %T\n", transformedState.NewCredentials)
//			return fmt.Errorf("failed to marshal State: %v", err)
//		}
//
//		// Step 4: Write both the transformed `State` and `NewCredentials` to the file
//		_, err = file.Write(stateData)
//		if err != nil {
//			return fmt.Errorf("failed to write State data to file: %v", err)
//		}
//
//		_, err = file.Write(newCredentialsData)
//		if err != nil {
//			return fmt.Errorf("failed to write NewCredentials data to file: %v", err)
//		}
//	}
//
//	fmt.Printf("Data successfully written to file: %s\n", filename)
//	return nil
//}
//
////	func loadFromFile(filename string) ([]mls.State, error) {
////		// Read the binary data from the file
////		data, err := os.ReadFile(filename)
////		if err != nil {
////			return nil, fmt.Errorf("failed to read file: %v", err)
////		}
////
////		// Use `syntax.Unmarshal` to deserialize the binary data back into a `states` slice
////		var states []mls.State
////		_, err = syntax.Unmarshal(data, &states)
////		if err != nil {
////			return nil, fmt.Errorf("failed to unmarshal data: %v", err)
////		}
////
////		fmt.Printf("Data successfully read from file: %s\n", filename)
////		return states, nil
////	}
//func loadFromFile(filename string) ([]mls.State, error) {
//	// Open the file for reading
//	file, err := os.Open(filename)
//	if err != nil {
//		return nil, fmt.Errorf("failed to open file: %v", err)
//	}
//	defer file.Close()
//
//	var states []mls.State
//
//	// Read the file iteratively to reconstruct each `State`
//	for {
//		// Step 1: Read the main `State` data (without `NewCredentials`)
//		stateData := make([]byte, 1024) // Adjust buffer size as needed
//		n, err := file.Read(stateData)
//		if err != nil {
//			break // EOF or an error indicates we're done
//		}
//		stateData = stateData[:n] // Trim to actual read size
//
//		var partialState mls.State
//		_, err = syntax.Unmarshal(stateData, &partialState)
//		if err != nil {
//			return nil, fmt.Errorf("failed to unmarshal State data: %v", err)
//		}
//
//		// Step 2: Read the `NewCredentials` data
//		newCredentialsData := make([]byte, 1024) // Adjust buffer size as needed
//		n, err = file.Read(newCredentialsData)
//		if err != nil {
//			return nil, fmt.Errorf("failed to read NewCredentials data: %v", err)
//		}
//		newCredentialsData = newCredentialsData[:n] // Trim to actual read size
//
//		// Step 3: Deserialize `NewCredentials` using the wrapper
//		var newCredentialsWrapper wrappedNewCredentials
//		_, err = syntax.Unmarshal(newCredentialsData, &newCredentialsWrapper)
//		if err != nil {
//			return nil, fmt.Errorf("failed to unmarshal NewCredentials: %v", err)
//		}
//
//		// Step 4: Convert `map[LeafIndex]uint8` back to `map[LeafIndex]bool`
//		newCredentials := make(map[mls.LeafIndex]bool)
//		for k, v := range newCredentialsWrapper.NewCredentials {
//			newCredentials[k] = v != 0 // uint8 → bool (1 → true, 0 → false)
//		}
//
//		// Step 5: Combine back into the full `State` struct
//		partialState.NewCredentials = newCredentials
//
//		// Add to the result slice
//		states = append(states, partialState)
//	}
//
//	fmt.Printf("Data successfully read from file: %s\n", filename)
//	return states, nil
//}
