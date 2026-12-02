// Package dcv1 defines the Apache-2.0 DCV1 wire header and additive v9/v10 extension
// column definitions (dcv1_ext=8 cols 94..97 and dcv1_ext=9 cols 98..101).
package dcv1

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
)

const (
	DCV1FormatVersion  = 1
	DCV1ExtVersionV9   = 8
	DCV1ExtVersionV10  = 9
	MaxDCV1ExtNodes    = 1 << 24
	dcv1ExtHeaderBytes = 10
)

var (
	dcv1ExtV9Magic  = [4]byte{'D', 'C', 'V', '9'}
	dcv1ExtV10Magic = [4]byte{'D', 'C', 'V', 'A'}
)

// DCV1Tables stores the string dictionary tables embedded inside graph.json.gz head.tables.
type DCV1Tables struct {
	Verdicts  []string `json:"verdicts"`
	Kinds     []string `json:"kinds"`
	EdgeKinds []string `json:"edge_kinds"`
	Tiers     []string `json:"tiers"`
	Trusts    []string `json:"trusts"`
	Vis       []string `json:"vis"`
}

// DCV1Header models the canonical graph.json.gz header metadata (head.v = 1).
type DCV1Header struct {
	V        int               `json:"v"`
	DCV1Ext  int               `json:"dcv1_ext,omitempty"`
	Strings  []string          `json:"strings"`
	Files    []string          `json:"files"`
	Langs    []string          `json:"langs"`
	Tables   DCV1Tables        `json:"tables"`
	Meta     map[string]any    `json:"meta,omitempty"`
	Findings []json.RawMessage `json:"findings,omitempty"`
}

// DCV1ExtV9 stores additive v9 extension columns 94..97 (dcv1_ext = 8) aligned per node index.
type DCV1ExtV9 struct {
	NTierEntitlement    []int8   // col 94: [-1..2] (-1=n/a, 0=COMMUNITY, 1=PRO, 2=ENTERPRISE)
	NTriagePinState     []int8   // col 95: [-1..3]
	NAutopatchCertState []int8   // col 96: [-1..3]
	NWatermarkEpoch     []uint16 // col 97: [0..65535]
}

// DCV1ExtV10 stores additive v10 extension columns 98..101 (dcv1_ext = 9) aligned per node index.
type DCV1ExtV10 struct {
	NNosqlHazardMask   []uint16 // col 98: upper byte 0xFF00 == 0
	NInmemFiberMask    []uint16 // col 99: upper byte 0xFF00 == 0
	NBrokerEosMask     []uint16 // col 100: upper byte 0xFF00 == 0
	NCapvmTardosCohort []uint16 // col 101: [0..65535]
}

func checkU16MaskLowByte(name string, s []uint16, numNodes int) error {
	if s == nil {
		return nil
	}
	if len(s) != numNodes {
		return fmt.Errorf("%s len=%d != numNodes=%d", name, len(s), numNodes)
	}
	for i, v := range s {
		if (v & 0xFF00) != 0 {
			return fmt.Errorf("%s[%d]=0x%04x has non-zero upper byte (0xFF00)", name, i, v)
		}
	}
	return nil
}

// ValidateDCV1ExtV10Columns checks length alignment and value bounds on cols 98..101.
func ValidateDCV1ExtV10Columns(numNodes int, cols DCV1ExtV10) error {
	if numNodes < 0 || numNodes > MaxDCV1ExtNodes {
		return fmt.Errorf("dcv1_ext=9 numNodes=%d outside [0..%d]", numNodes, MaxDCV1ExtNodes)
	}
	if err := checkU16MaskLowByte("n_nosql_hazard_mask", cols.NNosqlHazardMask, numNodes); err != nil {
		return err
	}
	if err := checkU16MaskLowByte("n_inmem_fiber_mask", cols.NInmemFiberMask, numNodes); err != nil {
		return err
	}
	if err := checkU16MaskLowByte("n_broker_eos_mask", cols.NBrokerEosMask, numNodes); err != nil {
		return err
	}
	if cols.NCapvmTardosCohort != nil && len(cols.NCapvmTardosCohort) != numNodes {
		return fmt.Errorf("n_capvm_tardos_cohort len=%d != numNodes=%d", len(cols.NCapvmTardosCohort), numNodes)
	}
	return nil
}

func inferV10NumNodes(cols DCV1ExtV10) int {
	switch {
	case cols.NNosqlHazardMask != nil:
		return len(cols.NNosqlHazardMask)
	case cols.NInmemFiberMask != nil:
		return len(cols.NInmemFiberMask)
	case cols.NBrokerEosMask != nil:
		return len(cols.NBrokerEosMask)
	case cols.NCapvmTardosCohort != nil:
		return len(cols.NCapvmTardosCohort)
	default:
		return 0
	}
}

// EncodeDCV1ExtV10Binary packs cols 98..101 into a deterministic little-endian DCVA binary frame.
func EncodeDCV1ExtV10Binary(cols DCV1ExtV10) ([]byte, error) {
	numNodes := inferV10NumNodes(cols)
	if err := ValidateDCV1ExtV10Columns(numNodes, cols); err != nil {
		return nil, err
	}
	var presence uint8
	var payloadBytes uint64
	n64 := uint64(numNodes)
	if cols.NNosqlHazardMask != nil {
		presence |= 1 << 0
		payloadBytes += n64 * 2
	}
	if cols.NInmemFiberMask != nil {
		presence |= 1 << 1
		payloadBytes += n64 * 2
	}
	if cols.NBrokerEosMask != nil {
		presence |= 1 << 2
		payloadBytes += n64 * 2
	}
	if cols.NCapvmTardosCohort != nil {
		presence |= 1 << 3
		payloadBytes += n64 * 2
	}
	if payloadBytes > uint64(math.MaxInt-dcv1ExtHeaderBytes) {
		return nil, fmt.Errorf("dcv1_ext=9 payloadBytes=%d overflows int", payloadBytes)
	}

	buf := make([]byte, dcv1ExtHeaderBytes+int(payloadBytes))
	copy(buf[0:4], dcv1ExtV10Magic[:])
	buf[4] = byte(DCV1ExtVersionV10)
	buf[5] = presence
	binary.LittleEndian.PutUint32(buf[6:10], uint32(numNodes))

	off := dcv1ExtHeaderBytes
	writeU16 := func(s []uint16) {
		for _, v := range s {
			binary.LittleEndian.PutUint16(buf[off:off+2], v)
			off += 2
		}
	}
	if cols.NNosqlHazardMask != nil {
		writeU16(cols.NNosqlHazardMask)
	}
	if cols.NInmemFiberMask != nil {
		writeU16(cols.NInmemFiberMask)
	}
	if cols.NBrokerEosMask != nil {
		writeU16(cols.NBrokerEosMask)
	}
	if cols.NCapvmTardosCohort != nil {
		writeU16(cols.NCapvmTardosCohort)
	}
	return buf, nil
}

// DecodeDCV1ExtV10Binary unpacks and validates a DCVA little-endian binary frame.
func DecodeDCV1ExtV10Binary(data []byte) (DCV1ExtV10, error) {
	if len(data) < dcv1ExtHeaderBytes {
		return DCV1ExtV10{}, fmt.Errorf("dcv1_ext=9 binary truncated: len=%d < %d", len(data), dcv1ExtHeaderBytes)
	}
	if !bytes.Equal(data[0:4], dcv1ExtV10Magic[:]) {
		return DCV1ExtV10{}, fmt.Errorf("dcv1_ext=9 invalid magic %q", data[0:4])
	}
	if int(data[4]) != DCV1ExtVersionV10 {
		return DCV1ExtV10{}, fmt.Errorf("dcv1_ext=9 version=%d, want %d", data[4], DCV1ExtVersionV10)
	}
	presence := data[5]
	if (presence & 0xF0) != 0 {
		return DCV1ExtV10{}, fmt.Errorf("dcv1_ext=9 reserved presence bits set: 0x%02x", presence)
	}
	numNodesU32 := binary.LittleEndian.Uint32(data[6:10])
	if numNodesU32 > MaxDCV1ExtNodes {
		return DCV1ExtV10{}, fmt.Errorf("dcv1_ext=9 numNodes=%d exceeds MaxDCV1ExtNodes=%d", numNodesU32, MaxDCV1ExtNodes)
	}
	numNodes := int(numNodesU32)
	n64 := uint64(numNodesU32)
	var expected uint64
	for bit := uint8(0); bit < 4; bit++ {
		if (presence & (1 << bit)) != 0 {
			expected += n64 * 2
		}
	}
	if uint64(len(data)) != uint64(dcv1ExtHeaderBytes)+expected {
		return DCV1ExtV10{}, fmt.Errorf("dcv1_ext=9 payload len=%d, want %d", len(data)-dcv1ExtHeaderBytes, expected)
	}

	off := dcv1ExtHeaderBytes
	readU16 := func() []uint16 {
		s := make([]uint16, numNodes)
		for i := 0; i < numNodes; i++ {
			s[i] = binary.LittleEndian.Uint16(data[off : off+2])
			off += 2
		}
		return s
	}
	var out DCV1ExtV10
	if (presence & (1 << 0)) != 0 {
		out.NNosqlHazardMask = readU16()
	}
	if (presence & (1 << 1)) != 0 {
		out.NInmemFiberMask = readU16()
	}
	if (presence & (1 << 2)) != 0 {
		out.NBrokerEosMask = readU16()
	}
	if (presence & (1 << 3)) != 0 {
		out.NCapvmTardosCohort = readU16()
	}
	if err := ValidateDCV1ExtV10Columns(numNodes, out); err != nil {
		return DCV1ExtV10{}, err
	}
	return out, nil
}

// EncodeDecodeDCV1ExtV10RoundTrip performs a full binary encode/decode round-trip with strict validation.
func EncodeDecodeDCV1ExtV10RoundTrip(cols DCV1ExtV10) (DCV1ExtV10, error) {
	b, err := EncodeDCV1ExtV10Binary(cols)
	if err != nil {
		return DCV1ExtV10{}, err
	}
	return DecodeDCV1ExtV10Binary(b)
}
