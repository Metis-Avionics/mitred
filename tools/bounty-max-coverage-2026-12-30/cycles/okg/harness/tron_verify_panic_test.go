// REPRODUCTION HARNESS — WRITTEN BUT NOT EXECUTED in this cycle.
// An execution-risk flag on the cloned tree prohibited build/test of clone
// content this session; the harness is delivered for Leo / a later cycle to
// run. Expected behaviour on the traced code: the three short-signature
// cases PANIC (index out of range) at HEAD 89c5153; the 65-byte control
// returns an error or nil, never a panic.
//
// To run (in a cleared environment):
//   cp tron_verify_panic_test.go clones/go-wallet-sdk/coins/tron/
//   cd clones/go-wallet-sdk/coins/tron && go test -run TestTronVerifyShortSignature -v .
package tron

import "testing"

func TestTronVerifyShortSignature(t *testing.T) {
	short := []string{"", "00", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccdd"} // 0, 1, 64 bytes
	for _, sig := range short {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("VerifyMessage(sig %d bytes) panicked: %v", len(sig)/2, r)
				}
			}()
			_ = VerifyMessage("hello", "02b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1", sig)
		}()
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("VerifyMessageWithAddress(sig %d bytes) panicked: %v", len(sig)/2, r)
				}
			}()
			_ = VerifyMessageWithAddress("hello", "TXYZ12345678901234567890123456789", sig)
		}()
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("VerifyMessageV1(sig %d bytes) panicked: %v", len(sig)/2, r)
				}
			}()
			_ = VerifyMessageV1("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", "TXYZ12345678901234567890123456789", sig, true)
		}()
	}
	// Control: a 65-byte signature must not panic (verification result itself is irrelevant).
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("control (65-byte sig) panicked: %v", r)
		}
	}()
	sig65 := "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00" + "1b"
	_ = VerifyMessage("hello", "02b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1", sig65)
}
