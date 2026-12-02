package dcv1_test

import (
	"bytes"
	"encoding/binary"
	"sync"
	"testing"

	"codegraph.local/oss/pkg/codegraph/dcv1"
)

func TestDCV1ExtV10CodecInvariantsAndTrailingGarbage(t *testing.T) {
	// Empty frame round-trip (0 nodes, presence = 0).
	emptyBytes, err := dcv1.EncodeDCV1ExtV10Binary(dcv1.DCV1ExtV10{})
	if err != nil {
		t.Fatalf("empty EncodeDCV1ExtV10Binary failed: %v", err)
	}
	if len(emptyBytes) != 10 || string(emptyBytes[:4]) != "DCVA" || emptyBytes[4] != 9 {
		t.Fatalf("unexpected header for empty DCVA frame: %x", emptyBytes)
	}
	if _, err := dcv1.DecodeDCV1ExtV10Binary(emptyBytes); err != nil {
		t.Fatalf("empty DecodeDCV1ExtV10Binary failed: %v", err)
	}

	// Valid 3-node multi-column round-trip.
	in := dcv1.DCV1ExtV10{
		NNosqlHazardMask:   []uint16{0x00, 0x15, 0xFF},
		NInmemFiberMask:    []uint16{0x01, 0x00, 0x80},
		NBrokerEosMask:     []uint16{0x00, 0x42, 0x7F},
		NCapvmTardosCohort: []uint16{0, 1024, 65535},
	}
	raw, err := dcv1.EncodeDCV1ExtV10Binary(in)
	if err != nil {
		t.Fatalf("EncodeDCV1ExtV10Binary failed: %v", err)
	}
	out, err := dcv1.DecodeDCV1ExtV10Binary(raw)
	if err != nil {
		t.Fatalf("DecodeDCV1ExtV10Binary failed: %v", err)
	}
	if len(out.NCapvmTardosCohort) != 3 || out.NCapvmTardosCohort[2] != 65535 || out.NNosqlHazardMask[2] != 0xFF {
		t.Fatalf("round-trip mismatch: %+v", out)
	}

	// Trailing garbage byte MUST be rejected (Invariant #9).
	withGarbage := append(append([]byte(nil), raw...), 0xAA)
	if _, err := dcv1.DecodeDCV1ExtV10Binary(withGarbage); err == nil {
		t.Fatal("expected trailing garbage byte to fail DecodeDCV1ExtV10Binary")
	}

	// Truncated payload MUST be rejected.
	if _, err := dcv1.DecodeDCV1ExtV10Binary(raw[:len(raw)-1]); err == nil {
		t.Fatal("expected truncated payload to fail DecodeDCV1ExtV10Binary")
	}

	// Reserved presence bits (0xF0) MUST be rejected.
	badPresence := append([]byte(nil), emptyBytes...)
	badPresence[5] = 0x10
	if _, err := dcv1.DecodeDCV1ExtV10Binary(badPresence); err == nil {
		t.Fatal("expected reserved presence bit 0x10 to fail")
	}

	// Node count > MaxDCV1ExtNodes MUST be rejected without huge allocation.
	hugeHeader := []byte{'D', 'C', 'V', 'A', 9, 0x01, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(hugeHeader[6:10], uint32(dcv1.MaxDCV1ExtNodes+1))
	if _, err := dcv1.DecodeDCV1ExtV10Binary(hugeHeader); err == nil {
		t.Fatal("expected numNodes > MaxDCV1ExtNodes to fail")
	}

	// Mismatched column slice lengths MUST fail.
	if _, err := dcv1.EncodeDCV1ExtV10Binary(dcv1.DCV1ExtV10{
		NNosqlHazardMask: []uint16{1, 2},
		NBrokerEosMask:   []uint16{1},
	}); err == nil {
		t.Fatal("expected mismatched column lengths to fail")
	}

	// Non-zero upper byte (0xFF00) on cols 98..100 in raw binary MUST fail on decode.
	tampered := append([]byte(nil), raw...)
	tampered[11] = 0x01 // sets high byte of NNosqlHazardMask[0]
	if _, err := dcv1.DecodeDCV1ExtV10Binary(tampered); err == nil {
		t.Fatal("expected non-zero upper byte in decoded col 98 to fail")
	}

	// Concurrent encode/decode determinism under -race.
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b2, err := dcv1.EncodeDCV1ExtV10Binary(in)
			if err != nil || !bytes.Equal(b2, raw) {
				t.Errorf("concurrent EncodeDCV1ExtV10Binary non-deterministic: err=%v", err)
			}
		}()
	}
	wg.Wait()
}

func FuzzDecodeDCV1ExtV10Binary(f *testing.F) {
	valid, _ := dcv1.EncodeDCV1ExtV10Binary(dcv1.DCV1ExtV10{
		NNosqlHazardMask:   []uint16{0x01, 0x02},
		NCapvmTardosCohort: []uint16{7, 65535},
	})
	f.Add(valid)
	f.Add([]byte("DCVA\x09\x00\x00\x00\x00\x00"))
	f.Add([]byte("DCV9\x08\x01\x01\x00\x00\x00\x00\x01"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			return
		}
		cols, err := dcv1.DecodeDCV1ExtV10Binary(data)
		if err != nil {
			return
		}
		reenc, err := dcv1.EncodeDCV1ExtV10Binary(cols)
		if err != nil {
			t.Fatalf("re-encoding decoded valid DCVA frame failed: %v", err)
		}
		if cols.NNosqlHazardMask != nil || cols.NInmemFiberMask != nil || cols.NBrokerEosMask != nil || cols.NCapvmTardosCohort != nil {
			if !bytes.Equal(reenc, data) {
				t.Fatalf("non-bijective non-empty DCVA frame: got %x want %x", reenc, data)
			}
		}
	})
}
