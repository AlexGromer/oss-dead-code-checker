// Package core provides the Apache-2.0 deterministic primitives, capability masks,
// DLP/LLMBridge contracts, and Dependency Injection boundaries for CodeGraph OSS.
// It has zero commercial dependencies and zero SQLite dependencies.
package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"runtime"
	"strings"
	"sync"
)

// V3Verdict encodes strict three-valued decidability for Deadcode v2 + M1..M62.
// Lattice order: REFUTED_WITH_WITNESS < UNKNOWN_BOUNDED < PROVED.
type V3Verdict string

const (
	VerdictProved             V3Verdict = "PROVED"
	VerdictUnknownBounded     V3Verdict = "UNKNOWN_BOUNDED"
	VerdictRefutedWithWitness V3Verdict = "REFUTED_WITH_WITNESS"
)

func verdictRank(v V3Verdict) int {
	switch v {
	case VerdictRefutedWithWitness:
		return 0
	case VerdictUnknownBounded:
		return 1
	case VerdictProved:
		return 2
	default:
		// Fail closed on unrecognized verdicts.
		return 1
	}
}

// MeetV3 returns the greatest lower bound in the V3 lattice:
// REFUTED_WITH_WITNESS < UNKNOWN_BOUNDED < PROVED.
func MeetV3(a, b V3Verdict) V3Verdict {
	ra, rb := verdictRank(a), verdictRank(b)
	r := ra
	if rb < r {
		r = rb
	}
	switch r {
	case 0:
		return VerdictRefutedWithWitness
	case 2:
		return VerdictProved
	default:
		return VerdictUnknownBounded
	}
}

// NormalizeNegZero maps -0.0 to +0.0 so canonical serialization never emits "-0".
func NormalizeNegZero(v float64) float64 {
	if v == 0 {
		return 0
	}
	return v
}

// SatAddI64 adds two int64 values with overflow detection and clamping.
func SatAddI64(a, b int64) (int64, bool) {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64, true
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64, true
	}
	return a + b, false
}

var jsonMarshalerType = reflect.TypeOf((*json.Marshaler)(nil)).Elem()

func normalizeJSONValue(rv reflect.Value, visiting map[uintptr]bool) (reflect.Value, error) {
	if !rv.IsValid() {
		return rv, nil
	}
	if rv.Type().Implements(jsonMarshalerType) {
		return rv, nil
	}
	if rv.CanAddr() && rv.Addr().Type().Implements(jsonMarshalerType) {
		return rv, nil
	}
	switch rv.Kind() {
	case reflect.Float32, reflect.Float64:
		f := rv.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return reflect.Value{}, fmt.Errorf("CanonicalJSON: non-finite float %v", f)
		}
		if f == 0 {
			out := reflect.New(rv.Type()).Elem()
			out.SetFloat(0)
			return out, nil
		}
		return rv, nil
	case reflect.Interface:
		if rv.IsNil() {
			return rv, nil
		}
		elem, err := normalizeJSONValue(rv.Elem(), visiting)
		if err != nil {
			return reflect.Value{}, err
		}
		out := reflect.New(rv.Type()).Elem()
		if elem.IsValid() {
			out.Set(elem)
		}
		return out, nil
	case reflect.Ptr:
		if rv.IsNil() {
			return rv, nil
		}
		ptrAddr := rv.Pointer()
		if visiting[ptrAddr] {
			return reflect.Value{}, errors.New("CanonicalJSON: cyclic pointer detected")
		}
		visiting[ptrAddr] = true
		defer delete(visiting, ptrAddr)
		elem, err := normalizeJSONValue(rv.Elem(), visiting)
		if err != nil {
			return reflect.Value{}, err
		}
		out := reflect.New(rv.Type().Elem())
		out.Elem().Set(elem)
		return out, nil
	case reflect.Struct:
		t := rv.Type()
		out := reflect.New(t).Elem()
		out.Set(rv)
		for i := 0; i < rv.NumField(); i++ {
			sf := t.Field(i)
			if !out.Field(i).CanSet() {
				continue
			}
			if sf.Tag.Get("json") == "-" {
				continue
			}
			fv, err := normalizeJSONValue(rv.Field(i), visiting)
			if err != nil {
				return reflect.Value{}, err
			}
			out.Field(i).Set(fv)
		}
		return out, nil
	case reflect.Slice:
		if rv.IsNil() {
			return rv, nil
		}
		n := rv.Len()
		out := reflect.MakeSlice(rv.Type(), n, n)
		for i := 0; i < n; i++ {
			ev, err := normalizeJSONValue(rv.Index(i), visiting)
			if err != nil {
				return reflect.Value{}, err
			}
			out.Index(i).Set(ev)
		}
		return out, nil
	case reflect.Array:
		n := rv.Len()
		out := reflect.New(rv.Type()).Elem()
		for i := 0; i < n; i++ {
			ev, err := normalizeJSONValue(rv.Index(i), visiting)
			if err != nil {
				return reflect.Value{}, err
			}
			out.Index(i).Set(ev)
		}
		return out, nil
	case reflect.Map:
		if rv.IsNil() {
			return rv, nil
		}
		out := reflect.MakeMapWithSize(rv.Type(), rv.Len())
		iter := rv.MapRange()
		for iter.Next() {
			kv, err := normalizeJSONValue(iter.Key(), visiting)
			if err != nil {
				return reflect.Value{}, err
			}
			vv, err := normalizeJSONValue(iter.Value(), visiting)
			if err != nil {
				return reflect.Value{}, err
			}
			out.SetMapIndex(kv, vv)
		}
		return out, nil
	default:
		return rv, nil
	}
}

// CanonicalJSON emits deterministic compact Go JSON with SetEscapeHTML(false),
// recursively normalizing -0.0 -> +0.0 and rejecting NaN/Inf floats and cycles.
func CanonicalJSON(v any) ([]byte, error) {
	normVal := v
	if v != nil {
		nv, err := normalizeJSONValue(reflect.ValueOf(v), make(map[uintptr]bool))
		if err != nil {
			return nil, err
		}
		if nv.IsValid() {
			normVal = nv.Interface()
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(normVal); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

type parallelChunk struct {
	start, end int
}

func parallelForChunks(n, workers int) []parallelChunk {
	if n <= 0 {
		return nil
	}
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	if workers <= 0 {
		workers = 1
	}
	if workers > n {
		workers = n
	}
	q := n / workers
	rem := n % workers
	chunks := make([]parallelChunk, 0, workers)
	start := 0
	for w := 0; w < workers; w++ {
		size := q
		if w < rem {
			size++
		}
		end := start + size
		chunks = append(chunks, parallelChunk{start: start, end: end})
		start = end
	}
	return chunks
}

// ParallelFor executes fn deterministically across [0, n) using a bounded worker pool
// with quotient/remainder chunking that is overflow-safe up to math.MaxInt.
func ParallelFor(n, workers int, fn func(idx int)) {
	if n <= 0 || fn == nil {
		return
	}
	chunks := parallelForChunks(n, workers)
	if len(chunks) <= 1 {
		for i := 0; i < n; i++ {
			fn(i)
		}
		return
	}
	var wg sync.WaitGroup
	for _, c := range chunks {
		wg.Add(1)
		go func(s, e int) {
			defer wg.Done()
			for i := s; i < e; i++ {
				fn(i)
			}
		}(c.start, c.end)
	}
	wg.Wait()
}

// LicenseTier identifies the packaging tier of a CodeGraph license or capability.
type LicenseTier string

const (
	TierCommunity  LicenseTier = "COMMUNITY"
	TierPro        LicenseTier = "PRO"
	TierEnterprise LicenseTier = "ENTERPRISE"
)

func tierRank(t LicenseTier) int {
	switch t {
	case TierCommunity:
		return 1
	case TierPro:
		return 2
	case TierEnterprise:
		return 3
	default:
		return 0
	}
}

// ValidTier reports whether t is one of COMMUNITY, PRO, or ENTERPRISE.
func ValidTier(t LicenseTier) bool {
	return tierRank(t) > 0
}

// TierSatisfies checks whether granted tier authorizes required tier.
func TierSatisfies(granted, required LicenseTier) bool {
	gr, rr := tierRank(granted), tierRank(required)
	return gr > 0 && rr > 0 && gr >= rr
}

// 128-bit engine capability mask constants (EngineMaskLo + EngineMaskHi).
// EngineMaskLo: bit 0 = DeadcodeV2, bits 1..58 = M1..M58, 59 = A1, 60 = A2, 61 = A3, 62 = MCPPro, 63 = MCPEnterprise.
const (
	EngineBitDeadcodeV2    uint = 0
	EngineBitA1            uint = 59
	EngineBitA2            uint = 60
	EngineBitA3            uint = 61
	EngineBitMCPPro        uint = 62
	EngineBitMCPEnterprise uint = 63
)

// EngineMaskHi V10 bit assignments (bits 0..9, preserving v9 bits 0..3):
// bits 0..3 (v9): MultiRepoFederation, SovereignAirGapLocalT0, ForensicWatermarkCGLICWM, HSMHardwareAttestation.
// bits 4..9 (v10): M59_CapVMTardos, M60_NoSQLDoc, M61_InMemLua, M62_BrokerStream, PerpetualFallback, LLMBridgeLocalT0.
const (
	EngineHiBitFederation        uint = 0
	EngineHiBitAirGap            uint = 1
	EngineHiBitWatermark         uint = 2
	EngineHiBitHSM               uint = 3
	EngineHiBitM59CapVMTardos    uint = 4
	EngineHiBitM59CapVM          uint = EngineHiBitM59CapVMTardos
	EngineHiBitM60NoSQLDoc       uint = 5
	EngineHiBitM61InMemLua       uint = 6
	EngineHiBitM62BrokerStream   uint = 7
	EngineHiBitM62Broker         uint = EngineHiBitM62BrokerStream
	EngineHiBitPerpetualFallback uint = 8
	EngineHiBitLLMBridgeLocalT0  uint = 9

	EngineMaskHiAllowedV9         uint64 = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 3)
	AllowedEngineHiMask           uint64 = 0x03FF
	EngineMaskHiAllowed           uint64 = AllowedEngineHiMask
	ProAllowedEngineHiMask        uint64 = 0x03F4
	EnterpriseAllowedEngineHiMask uint64 = AllowedEngineHiMask
)

// EngineMask128 packs the 128-bit engine entitlement mask.
type EngineMask128 struct {
	Lo uint64 `json:"engine_mask_lo"`
	Hi uint64 `json:"engine_mask_hi"`
}

// EngineMaskBitM returns the bitmask in EngineMaskLo for engine M{n} (1 <= n <= 58).
func EngineMaskBitM(m int) (uint64, error) {
	if m < 1 || m > 58 {
		return 0, fmt.Errorf("engine index M%d out of range [1..58]", m)
	}
	return uint64(1) << uint(m), nil
}

// HasEngineLo reports whether bit b (0..63) is enabled in maskLo.
func HasEngineLo(maskLo uint64, b uint) bool {
	if b > 63 {
		return false
	}
	return (maskLo & (uint64(1) << b)) != 0
}

// HasEngineHi reports whether bit b (0..9) is enabled in maskHi.
func HasEngineHi(maskHi uint64, b uint) bool {
	if b > 9 {
		return false
	}
	return (maskHi & (uint64(1) << b)) != 0
}

// DefaultCommunityMaskLo returns the bitmask for Community OSS: DeadcodeV2 + M1..M3 + M58 (light).
func DefaultCommunityMaskLo() uint64 {
	return (uint64(1) << EngineBitDeadcodeV2) |
		(uint64(1) << 1) |
		(uint64(1) << 2) |
		(uint64(1) << 3) |
		(uint64(1) << 58)
}

var proPrimaryEngines = []int{
	4, 5, 6, 7, 8,
	11, 12, 13, 14, 15, 16,
	18,
	20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
	37, 38, 39, 40, 41,
	51,
}

var enterpriseOnlyEngines = []int{
	9, 10, 17, 19,
	32, 33, 34, 35, 36,
	42, 43, 44, 45, 46, 47, 48, 49, 50,
	52, 53, 54, 55, 56, 57,
}

// DefaultProMaskLo returns the cumulative Pro capability mask: Community + 30 Pro engines + A1..A3 + MCPPro.
func DefaultProMaskLo() uint64 {
	m := DefaultCommunityMaskLo()
	for _, e := range proPrimaryEngines {
		m |= uint64(1) << uint(e)
	}
	m |= (uint64(1) << EngineBitA1) | (uint64(1) << EngineBitA2) | (uint64(1) << EngineBitA3) | (uint64(1) << EngineBitMCPPro)
	return m
}

// DefaultProMaskHi returns the Pro v10 Hi mask (0x03F4: Watermark, M59..M62, PerpetualFallback, LLMBridgeLocalT0).
func DefaultProMaskHi() uint64 {
	return ProAllowedEngineHiMask
}

// DefaultEnterpriseMaskLo returns the full M1..M58 + DeadcodeV2 + A1..A3 + MCPPro + MCPEnterprise mask.
func DefaultEnterpriseMaskLo() uint64 {
	m := DefaultProMaskLo()
	for _, e := range enterpriseOnlyEngines {
		m |= uint64(1) << uint(e)
	}
	m |= uint64(1) << EngineBitMCPEnterprise
	return m
}

// DefaultEnterpriseMaskHi returns all Enterprise Hi flags (0x03FF: bits 0..9).
func DefaultEnterpriseMaskHi() uint64 {
	return EnterpriseAllowedEngineHiMask
}

// ValidateTierEngineMasks verifies that maskLo and maskHi stay within the granted tier's envelope.
// EngineMaskHi bits 0..9 = AllowedEngineHiMask (0x03FF); Pro allows 0x03F4; Enterprise allows 0x03FF; Community requires 0.
func ValidateTierEngineMasks(tier LicenseTier, maskLo, maskHi uint64) error {
	if (maskHi & ^AllowedEngineHiMask) != 0 {
		return fmt.Errorf("cglic1: mask_hi=0x%016x has reserved bits outside 0x03FF", maskHi)
	}
	switch tier {
	case TierCommunity:
		if (maskLo & ^DefaultCommunityMaskLo()) != 0 || maskHi != 0 {
			return errors.New("cglic1: COMMUNITY license cannot enable paid engine or hi flags")
		}
	case TierPro:
		if (maskLo & ^DefaultProMaskLo()) != 0 {
			return errors.New("cglic1: PRO license cannot enable ENTERPRISE-only engines")
		}
		if (maskHi & ^ProAllowedEngineHiMask) != 0 {
			return fmt.Errorf("cglic1: PRO license mask_hi=0x%04x cannot enable Enterprise-only bits (Federation/AirGap/HSM)", maskHi)
		}
	case TierEnterprise:
		if (maskLo & ^DefaultEnterpriseMaskLo()) != 0 {
			return errors.New("cglic1: ENTERPRISE license has unknown Lo bits")
		}
	default:
		return fmt.Errorf("cglic1: invalid tier %q", tier)
	}
	return nil
}

// ValidateTierEngineMasksV10 is the v10 alias for ValidateTierEngineMasks.
func ValidateTierEngineMasksV10(tier LicenseTier, maskLo, maskHi uint64) error {
	return ValidateTierEngineMasks(tier, maskLo, maskHi)
}

// DLPMode governs data-loss prevention boundaries aligned with StoreV9/StoreV10 dlp_route_tier.
type DLPMode string

const (
	DLPLocalOpen       DLPMode = "LOCAL_OPEN"
	DLPLocalRestricted DLPMode = "LOCAL_RESTRICTED"
	DLPLocalRedacted   DLPMode = "LOCAL_REDACTED"
)

// ValidDLPMode reports whether m is one of the canonical DLP route tiers.
func ValidDLPMode(m DLPMode) bool {
	switch m {
	case DLPLocalOpen, DLPLocalRestricted, DLPLocalRedacted:
		return true
	default:
		return false
	}
}

// LLMBridgeMode isolates optional LLM orchestration (Surface B) from the Axiom A4 deterministic core.
type LLMBridgeMode string

const (
	ModeZeroLLM          LLMBridgeMode = "ZERO_LLM"
	ModeLocalT0          LLMBridgeMode = "LOCAL_T0"
	ModeBYOKCloud        LLMBridgeMode = "BYOK_CLOUD"
	ModeHostMCPDelegated LLMBridgeMode = "HOST_MCP_DELEGATED"
)

// ValidLLMBridgeMode reports whether mode is one of the 4 canonical LLMBridge modes.
func ValidLLMBridgeMode(mode LLMBridgeMode) bool {
	switch mode {
	case ModeZeroLLM, ModeLocalT0, ModeBYOKCloud, ModeHostMCPDelegated:
		return true
	default:
		return false
	}
}

// ErrRemoteLLMBlockedByDLP is returned when remote LLM delegation is requested under LOCAL_REDACTED.
var ErrRemoteLLMBlockedByDLP = errors.New("llmbridge: remote cloud/host mode forbidden under LOCAL_REDACTED DLP contour")

// ValidateLLMBridgeRoute enforces deterministic DLP isolation between Axiom A4 and Surface B.
func ValidateLLMBridgeRoute(mode LLMBridgeMode, dlp DLPMode) error {
	if !ValidLLMBridgeMode(mode) {
		return errors.New("llmbridge: unknown LLMBridgeMode")
	}
	if !ValidDLPMode(dlp) {
		return errors.New("llmbridge: unknown DLPMode")
	}
	if dlp == DLPLocalRedacted && (mode == ModeBYOKCloud || mode == ModeHostMCPDelegated) {
		return ErrRemoteLLMBlockedByDLP
	}
	return nil
}

// CapabilityGate is the DI boundary implemented by the Community OSS stub (!commercial)
// or the verified CGLIC1 commercial gate (commercial).
type CapabilityGate interface {
	ActiveTier() LicenseTier
	IsEngineEnabled(bit uint) bool
	IsHiFeatureEnabled(bit uint) bool
	ScrubMode() DLPMode
}

// QuorumSignalDigest is the public OSS representation of a salted hardware/cluster slot signal.
type QuorumSignalDigest struct {
	Slot      string `json:"slot"`
	SaltHex   string `json:"salt_hex"`
	DigestHex string `json:"digest_hex"`
}

// QuorumSignalProvider probes host/cluster slots for k-of-n fuzzy matching.
type QuorumSignalProvider interface {
	CollectObservedSlots(ctx context.Context) ([]QuorumSignalDigest, error)
}

// MonotonicAnchorStore persists and reads the HMAC-sealed high-water clock anchor.
type MonotonicAnchorStore interface {
	ReadMaxAnchorUnix(ctx context.Context, licenseID string) (int64, error)
	AdvanceAnchorUnix(ctx context.Context, licenseID string, nowUnix int64) error
}

// HSMAttestationProvider abstracts optional hardware TPM 2.0 / HSM RATA quotes.
type HSMAttestationProvider interface {
	AttestQuote(ctx context.Context, challenge []byte) ([]byte, error)
}

// LLMBridgeProvider routes Surface B prompts strictly honoring DLPMode constraints.
type LLMBridgeProvider interface {
	Mode() LLMBridgeMode
	RoutePrompt(ctx context.Context, dlp DLPMode, prompt string) (string, error)
}

// CommunityGate is the zero-dependency Apache-2.0 OSS CapabilityGate stub.
// It strictly authorizes only Community engines (DeadcodeV2, M1..M3, M58 light)
// and refuses all paid Lo and Hi capability bits.
type CommunityGate struct {
	DLP DLPMode
}

// NewCommunityGate returns a CommunityGate defaulting fail-closed to DLPLocalRedacted if dlp is empty/invalid.
func NewCommunityGate(dlp DLPMode) CommunityGate {
	if !ValidDLPMode(dlp) {
		dlp = DLPLocalRedacted
	}
	return CommunityGate{DLP: dlp}
}

func (g CommunityGate) ActiveTier() LicenseTier {
	return TierCommunity
}

func (g CommunityGate) IsEngineEnabled(bit uint) bool {
	return HasEngineLo(DefaultCommunityMaskLo(), bit)
}

func (g CommunityGate) IsHiFeatureEnabled(_ uint) bool {
	return false
}

func (g CommunityGate) ScrubMode() DLPMode {
	if !ValidDLPMode(g.DLP) {
		return DLPLocalRedacted
	}
	return g.DLP
}

var (
	reDLPKeyVal     = regexp.MustCompile(`(?i)\b(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key|ssn|token)\s*[:=]\s*("[^"]*"|'[^']*'|\S+)`)
	reDLPBearer     = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._\-+/=]{6,}`)
	reDLPHeaderAuth = regexp.MustCompile(`(?im)\b(authorization|x-api-key|x-auth-token|cookie|set-cookie|proxy-authorization)\s*:\s*[^\r\n]+`)
	reDLPSkToken    = regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{4,}\b`)
)

func isPEMBeginLine(low string) bool {
	return strings.Contains(low, "-----begin ") && strings.Contains(low, "private key-----")
}

func isPEMEndLine(low string) bool {
	return strings.Contains(low, "-----end ") && strings.Contains(low, "private key-----")
}

// ScrubDLPText redacts multiline PEM private-key blocks, credential headers, key/value secrets,
// Bearer/Basic tokens, and API keys while preserving non-sensitive lines unchanged.
func ScrubDLPText(input string) (string, bool) {
	lines := strings.Split(input, "\n")
	out := make([]string, len(lines))
	redacted := false
	inPEM := false

	for i, ln := range lines {
		cur := ln
		low := strings.ToLower(cur)
		if isPEMBeginLine(low) {
			redacted = true
			out[i] = "[REDACTED_BY_DLP]"
			inPEM = !isPEMEndLine(low)
			continue
		}
		if inPEM {
			redacted = true
			out[i] = "[REDACTED_BY_DLP]"
			if isPEMEndLine(low) {
				inPEM = false
			}
			continue
		}
		if isPEMEndLine(low) {
			redacted = true
			out[i] = "[REDACTED_BY_DLP]"
			continue
		}
		next := cur
		if strings.IndexByte(next, ':') >= 0 {
			next = reDLPHeaderAuth.ReplaceAllString(next, "${1}: [REDACTED_BY_DLP]")
		}
		if strings.ContainsAny(next, " \t\r\f\v") {
			next = reDLPBearer.ReplaceAllString(next, "${1} [REDACTED_BY_DLP]")
		}
		if strings.IndexByte(next, ':') >= 0 || strings.IndexByte(next, '=') >= 0 {
			next = reDLPKeyVal.ReplaceAllString(next, "${1}=[REDACTED_BY_DLP]")
		}
		if strings.Contains(next, "sk-") {
			next = reDLPSkToken.ReplaceAllString(next, "[REDACTED_BY_DLP]")
		}
		if next != cur {
			redacted = true
		}
		out[i] = next
	}
	return strings.Join(out, "\n"), redacted
}
