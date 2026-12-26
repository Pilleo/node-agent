package containerprofilemanager

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
)

const (
	// MaxCallStackDepth caps the number of frames converted into a single IdentifiedCallStack.
	MaxCallStackDepth = 256

	// Byte caps aligned with kubescape/storage ContainerProfile admission bounds.
	maxCallStackFunctionNameBytes = 1024
	maxCallStackSyscallBytes      = 64
	maxCallStackPathBytes         = 4096
	maxCallStackNetProtoBytes     = 32
	maxCallStackEndpointBytes     = 1024
	maxCallStackOpenFlags         = 32
	maxCallStackOpenFlagBytes     = 64
)

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// isUnresolvedHexAddress reports whether frame is a bare virtual memory
// address (e.g. "0x7f804d1e75da") emitted by IG ustack when no symbolizer
// resolved the PC. Deterministic module offsets like "libc.so.6+0x1234"
// return false and are preserved.
func isUnresolvedHexAddress(frame string) bool {
	if len(frame) < 3 || frame[0] != '0' || (frame[1] != 'x' && frame[1] != 'X') {
		return false
	}
	for i := 2; i < len(frame); i++ {
		c := frame[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

// BuildEnrichedCallStack converts leaf-first user-stack symbol strings (as emitted by
// Inspektor Gadget's ustack operator) and optional syscall context into a root-to-leaf
// IdentifiedCallStack plus its referenced runtime CallStackSymbols table.
//
// Bare unresolved virtual addresses (e.g. "0x7f804d1e75da") are dropped before
// enforcing MaxCallStackDepth so ASLR churn does not exhaust MaxCallStackSymbols.
// Returns (nil, nil) when no non-empty resolved frames remain.
func BuildEnrichedCallStack(
	syscall, path string,
	openFlags []string,
	netProto, endpoint string,
	leafFirstFrames []string,
) (*v1beta1.IdentifiedCallStack, map[string]v1beta1.CallStackSymbol) {
	cleaned := make([]string, 0, min(len(leafFirstFrames), MaxCallStackDepth))
	for _, raw := range leafFirstFrames {
		frame := strings.TrimSpace(raw)
		if frame == "" || isUnresolvedHexAddress(frame) {
			continue
		}
		cleaned = append(cleaned, frame)
		if len(cleaned) == MaxCallStackDepth {
			break
		}
	}
	if len(cleaned) == 0 {
		return nil, nil
	}

	ctx := normalizeCallStackContext(syscall, path, openFlags, netProto, endpoint)
	symbols := make(map[string]v1beta1.CallStackSymbol, len(cleaned))
	nodes := make([]v1beta1.CallStackNode, len(cleaned))

	// Reverse leaf-first input into root-to-leaf CallStackNode chain.
	for i := range cleaned {
		raw := cleaned[len(cleaned)-1-i]
		fnName, lineNo := splitFrameAndLine(raw)
		sym := v1beta1.CallStackSymbol{
			FunctionName: truncateUTF8(fnName, maxCallStackFunctionNameBytes),
		}
		key := symbolKey(sym)
		symbols[key] = sym
		nodes[i] = v1beta1.CallStackNode{
			Frame: v1beta1.StackFrame{
				FileID: key,
				Lineno: lineNo,
			},
		}
	}
	for i := len(nodes) - 2; i >= 0; i-- {
		nodes[i].Children = []v1beta1.CallStackNode{nodes[i+1]}
	}

	root := v1beta1.CallStackNode{
		Children: []v1beta1.CallStackNode{nodes[0]},
	}
	callID := deriveCallID(ctx, nodes)
	return &v1beta1.IdentifiedCallStack{
		CallID:    v1beta1.CallID(callID),
		CallStack: v1beta1.CallStack{Root: root},
		Context:   ctx,
	}, symbols
}

func normalizeCallStackContext(syscall, path string, openFlags []string, netProto, endpoint string) *v1beta1.CallStackContext {
	syscall = truncateUTF8(strings.TrimSpace(syscall), maxCallStackSyscallBytes)
	path = truncateUTF8(strings.TrimSpace(path), maxCallStackPathBytes)
	netProto = truncateUTF8(strings.TrimSpace(netProto), maxCallStackNetProtoBytes)
	endpoint = truncateUTF8(strings.TrimSpace(endpoint), maxCallStackEndpointBytes)

	var normFlags []string
	if len(openFlags) > 0 {
		normFlags = make([]string, 0, len(openFlags))
		for _, f := range openFlags {
			f = truncateUTF8(strings.TrimSpace(f), maxCallStackOpenFlagBytes)
			if f != "" {
				normFlags = append(normFlags, f)
			}
		}
		if len(normFlags) > 0 {
			slices.Sort(normFlags)
			normFlags = slices.Compact(normFlags)
			if len(normFlags) > maxCallStackOpenFlags {
				normFlags = normFlags[:maxCallStackOpenFlags]
			}
		} else {
			normFlags = nil
		}
	}

	if syscall == "" && path == "" && len(normFlags) == 0 && netProto == "" && endpoint == "" {
		return nil
	}
	return &v1beta1.CallStackContext{
		Syscall:   syscall,
		Path:      path,
		OpenFlags: normFlags,
		NetProto:  netProto,
		Endpoint:  endpoint,
	}
}

func splitFrameAndLine(frame string) (string, string) {
	if idx := strings.LastIndexByte(frame, ':'); idx > 0 && idx < len(frame)-1 {
		tail := frame[idx+1:]
		if n, err := strconv.Atoi(tail); err == nil && n > 0 {
			return frame[:idx], strconv.Itoa(n)
		}
	}
	return frame, ""
}

func symbolKey(sym v1beta1.CallStackSymbol) string {
	h := sha256.New()
	writeLenPrefixed(h, sym.FrameType)
	writeLenPrefixed(h, sym.FunctionName)
	writeLenPrefixed(h, sym.SourceFile)
	return "sym:" + hex.EncodeToString(h.Sum(nil))[:32]
}

// deriveCallID hashes (syscall, netProto) and the root-to-leaf frame chain.
// Path, OpenFlags, and Endpoint are intentionally excluded so dynamic path
// collapse in kubescape/storage can unify entries and enforce MaxContextsPerCallID,
// while ContainerProfileManager preserves distinct contexts via
// CalculateSHA256CallStackHash and CallStackSearchTree indexes frame chains.
func deriveCallID(ctx *v1beta1.CallStackContext, nodes []v1beta1.CallStackNode) string {
	h := sha256.New()
	if ctx != nil {
		writeLenPrefixed(h, ctx.Syscall)
		writeLenPrefixed(h, ctx.NetProto)
	}
	h.Write([]byte{0})
	for _, n := range nodes {
		writeLenPrefixed(h, n.Frame.FileID)
		writeLenPrefixed(h, n.Frame.Lineno)
	}
	return "cs:" + hex.EncodeToString(h.Sum(nil))[:16]
}

func writeLenPrefixed(h interface{ Write([]byte) (int, error) }, s string) {
	_, _ = h.Write([]byte(strconv.Itoa(len(s))))
	_, _ = h.Write([]byte{':'})
	_, _ = h.Write([]byte(s))
	_, _ = h.Write([]byte{0})
}
