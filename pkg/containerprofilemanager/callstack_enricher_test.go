package containerprofilemanager

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestBuildEnrichedCallStack_NormalizesAndSeparatesContexts(t *testing.T) {
	cs1, syms1 := BuildEnrichedCallStack(
		"openat",
		"/etc/app/config.yaml",
		[]string{"O_CLOEXEC", "O_RDONLY", "O_RDONLY"},
		"",
		"",
		[]string{"com.example.Reader.read:42", "com.example.Main.main"},
	)
	require.NotNil(t, cs1)
	require.Len(t, syms1, 2)
	require.NotNil(t, cs1.Context)
	assert.Equal(t, []string{"O_CLOEXEC", "O_RDONLY"}, cs1.Context.OpenFlags)

	// Root-to-leaf order: Main.main -> Reader.read
	require.Len(t, cs1.CallStack.Root.Children, 1)
	rootFrame := cs1.CallStack.Root.Children[0]
	assert.Equal(t, "com.example.Main.main", syms1[rootFrame.Frame.FileID].FunctionName)
	assert.True(t, strings.HasPrefix(rootFrame.Frame.FileID, "sym:"))
	require.Len(t, rootFrame.Children, 1)
	leafFrame := rootFrame.Children[0]
	assert.Equal(t, "com.example.Reader.read", syms1[leafFrame.Frame.FileID].FunctionName)
	assert.Equal(t, "42", leafFrame.Frame.Lineno)

	// Different OpenFlags input order produces identical CallID.
	cs1Reordered, _ := BuildEnrichedCallStack(
		"openat",
		"/etc/app/config.yaml",
		[]string{"O_RDONLY", "O_CLOEXEC"},
		"",
		"",
		[]string{"com.example.Reader.read:42", "com.example.Main.main"},
	)
	require.NotNil(t, cs1Reordered)
	assert.Equal(t, cs1.CallID, cs1Reordered.CallID)

	// Different path on the same (syscall, frame chain) shares CallID so storage
	// can unify collapsed dynamic contexts while preserving distinct Context values.
	cs2, _ := BuildEnrichedCallStack(
		"openat",
		"/app/secret.key",
		[]string{"O_RDONLY", "O_CLOEXEC"},
		"",
		"",
		[]string{"com.example.Reader.read:42", "com.example.Main.main"},
	)
	require.NotNil(t, cs2)
	assert.Equal(t, cs1.CallID, cs2.CallID)
	require.NotNil(t, cs2.Context)
	assert.NotEqual(t, cs1.Context.Path, cs2.Context.Path)

	// Different frame chain or different syscall produces a distinct CallID.
	csOtherFrame, _ := BuildEnrichedCallStack(
		"openat",
		"/etc/app/config.yaml",
		[]string{"O_RDONLY", "O_CLOEXEC"},
		"",
		"",
		[]string{"com.example.Writer.write:99", "com.example.Main.main"},
	)
	require.NotNil(t, csOtherFrame)
	assert.NotEqual(t, cs1.CallID, csOtherFrame.CallID)

	csOtherSyscall, _ := BuildEnrichedCallStack(
		"connect",
		"",
		nil,
		"tcp",
		"10.0.0.1:443",
		[]string{"com.example.Reader.read:42", "com.example.Main.main"},
	)
	require.NotNil(t, csOtherSyscall)
	assert.NotEqual(t, cs1.CallID, csOtherSyscall.CallID)
}

func TestBuildEnrichedCallStack_EmptyAndDepthCap(t *testing.T) {
	cs, syms := BuildEnrichedCallStack("openat", "/a", nil, "", "", []string{"", "   "})
	assert.Nil(t, cs)
	assert.Nil(t, syms)

	frames := make([]string, MaxCallStackDepth+20)
	for i := range frames {
		frames[i] = fmt.Sprintf("fn_%d", i)
	}
	cs, syms = BuildEnrichedCallStack("openat", "/a", nil, "", "", frames)
	require.NotNil(t, cs)
	assert.Len(t, syms, MaxCallStackDepth)
}

func TestBuildEnrichedCallStack_TruncatesUTF8ToStorageBounds(t *testing.T) {
	// Multi-byte UTF-8 rune (3 bytes each) crossing the 1024-byte boundary.
	longFn := strings.Repeat("α", 400) + strings.Repeat("λ", 200)
	longPath := "/" + strings.Repeat("é", 2500)
	longEndpoint := strings.Repeat("Ω", 600)

	cs, syms := BuildEnrichedCallStack("openat", longPath, nil, "tcp", longEndpoint, []string{longFn})
	require.NotNil(t, cs)
	require.Len(t, syms, 1)
	for _, sym := range syms {
		assert.LessOrEqual(t, len(sym.FunctionName), maxCallStackFunctionNameBytes)
		assert.True(t, utf8.ValidString(sym.FunctionName))
	}
	require.NotNil(t, cs.Context)
	assert.LessOrEqual(t, len(cs.Context.Path), maxCallStackPathBytes)
	assert.True(t, utf8.ValidString(cs.Context.Path))
	assert.LessOrEqual(t, len(cs.Context.Endpoint), maxCallStackEndpointBytes)
	assert.True(t, utf8.ValidString(cs.Context.Endpoint))
}

func TestBuildEnrichedCallStack_CapsOpenFlagsCountAndLength(t *testing.T) {
	flags := make([]string, 0, maxCallStackOpenFlags+10)
	for i := range maxCallStackOpenFlags + 10 {
		flags = append(flags, fmt.Sprintf("FLAG_%02d_%s", i, strings.Repeat("X", maxCallStackOpenFlagBytes+20)))
	}
	cs, _ := BuildEnrichedCallStack("openat", "/etc/hosts", flags, "", "", []string{"main.read"})
	require.NotNil(t, cs)
	require.NotNil(t, cs.Context)
	assert.Len(t, cs.Context.OpenFlags, maxCallStackOpenFlags)
	for _, f := range cs.Context.OpenFlags {
		assert.LessOrEqual(t, len(f), maxCallStackOpenFlagBytes)
		assert.True(t, utf8.ValidString(f))
	}
}

func TestBuildEnrichedCallStack_DropsUnresolvedHexAddresses(t *testing.T) {
	// All-hex stack returns (nil, nil).
	cs, syms := BuildEnrichedCallStack("openat", "/etc/hosts", []string{"O_RDONLY"}, "", "", []string{
		"0x7f804d1e75da",
		"0x55a742ffa005",
		"0XdeadBEEF",
	})
	assert.Nil(t, cs)
	assert.Nil(t, syms)

	// Mixed stack drops bare hex addresses, preserves resolved frames, and yields identical CallID across ASLR layouts.
	cs1, syms1 := BuildEnrichedCallStack("openat", "/etc/hosts", []string{"O_RDONLY"}, "", "", []string{
		"0x7f804d1e75da",
		"0x7fb363bd7601",
		"main.readConfig:42",
		"main.main:10",
	})
	cs2, syms2 := BuildEnrichedCallStack("openat", "/etc/hosts", []string{"O_RDONLY"}, "", "", []string{
		"0x7fff11223344",
		"0XdeadBEEF",
		"main.readConfig:42",
		"main.main:10",
	})
	require.NotNil(t, cs1)
	require.NotNil(t, cs2)
	assert.Len(t, syms1, 2)
	assert.Len(t, syms2, 2)
	assert.Equal(t, cs1.CallID, cs2.CallID)

	require.Len(t, cs1.CallStack.Root.Children, 1)
	rootFrame := cs1.CallStack.Root.Children[0]
	assert.Equal(t, "main.main", syms1[rootFrame.Frame.FileID].FunctionName)
	assert.Equal(t, "10", rootFrame.Frame.Lineno)
	require.Len(t, rootFrame.Children, 1)
	leafFrame := rootFrame.Children[0]
	assert.Equal(t, "main.readConfig", syms1[leafFrame.Frame.FileID].FunctionName)
	assert.Equal(t, "42", leafFrame.Frame.Lineno)

	// Module+offset and non-hex edge strings are preserved.
	csEdge, symsEdge := BuildEnrichedCallStack("openat", "/etc/hosts", nil, "", "", []string{
		"libc.so.6+0x1234",
		"0x",
		"0x123g",
		"0Xabc123",
	})
	require.NotNil(t, csEdge)
	assert.Len(t, symsEdge, 3)

	// Leading unresolved hex addresses do not consume the MaxCallStackDepth budget.
	frames := make([]string, 0, MaxCallStackDepth+5)
	for i := range 5 {
		frames = append(frames, fmt.Sprintf("0x7f00000000%02x", i))
	}
	for i := range MaxCallStackDepth {
		frames = append(frames, fmt.Sprintf("pkg.fn_%d:1", i))
	}
	csCap, _ := BuildEnrichedCallStack("openat", "/etc/hosts", nil, "", "", frames)
	require.NotNil(t, csCap)
	depth := 0
	cur := csCap.CallStack.Root
	for len(cur.Children) > 0 {
		cur = cur.Children[0]
		depth++
	}
	assert.Equal(t, MaxCallStackDepth, depth)
}
