package containerprofilemanager

import (
	"fmt"
	"testing"

	"github.com/goradd/maps"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/containerprofilemanager"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReportEnrichedCallStack_AtomicCapAndSizeAccounting(t *testing.T) {
	const cid = "cid-atomic"
	cd := &containerData{
		callStackSymbols: &maps.SafeMap[string, v1beta1.CallStackSymbol]{},
		callStacks:       &maps.SafeMap[string, *v1beta1.IdentifiedCallStack]{},
	}
	cpm := &ContainerProfileManager{
		containers: map[string]*ContainerEntry{
			cid: {data: cd},
		},
	}

	// Pre-fill symbol table to MaxCallStackSymbols - 1.
	for i := 0; i < v1beta1.MaxCallStackSymbols-1; i++ {
		cd.callStackSymbols.Set(fmt.Sprintf("sym:%032x", i), v1beta1.CallStackSymbol{FunctionName: fmt.Sprintf("f%d", i)})
	}

	// Admitting a stack with 2 NEW symbols must fail atomically (zero orphans, zero stack added).
	csTooBig, symsTooBig := containerprofilemanager.BuildEnrichedCallStack(
		"openat", "/etc/hosts", []string{"O_RDONLY"}, "", "", []string{"leaf", "root"},
	)
	require.NotNil(t, csTooBig)
	cpm.ReportEnrichedCallStack(cid, csTooBig, symsTooBig)
	assert.Equal(t, v1beta1.MaxCallStackSymbols-1, cd.callStackSymbols.Len())
	assert.Equal(t, 0, cd.callStacks.Len())
	assert.Equal(t, int64(0), cd.size.Load())

	// Admitting a stack with 1 NEW symbol succeeds atomically and charges size > 0.
	csFits, symsFits := containerprofilemanager.BuildEnrichedCallStack(
		"openat", "/etc/hosts", []string{"O_RDONLY"}, "", "", []string{"only_leaf"},
	)
	require.NotNil(t, csFits)
	cpm.ReportEnrichedCallStack(cid, csFits, symsFits)
	assert.Equal(t, v1beta1.MaxCallStackSymbols, cd.callStackSymbols.Len())
	assert.Equal(t, 1, cd.callStacks.Len())
	assert.Greater(t, cd.size.Load(), int64(0))

	// Duplicate stack is a no-op.
	prevSize := cd.size.Load()
	cpm.ReportEnrichedCallStack(cid, csFits, symsFits)
	assert.Equal(t, prevSize, cd.size.Load())

	// emptyEvents clears both callStacks and callStackSymbols.
	cd.emptyEvents()
	assert.Nil(t, cd.callStacks)
	assert.Nil(t, cd.callStackSymbols)
	assert.Nil(t, cd.getCallStackSymbols())
}

func TestCalculateSHA256CallStackHash_OpenFlagsOrderIndependent(t *testing.T) {
	cs1, _ := containerprofilemanager.BuildEnrichedCallStack(
		"openat", "/etc/hosts", []string{"O_RDONLY", "O_CLOEXEC"}, "", "", []string{"f1"},
	)
	cs2 := cs1.DeepCopy()
	cs2.Context.OpenFlags = []string{"O_CLOEXEC", "O_RDONLY", "O_CLOEXEC"}

	assert.Equal(t, CalculateSHA256CallStackHash(*cs1), CalculateSHA256CallStackHash(*cs2))

	cs3 := cs1.DeepCopy()
	cs3.Context.Path = "/etc/passwd"
	assert.NotEqual(t, CalculateSHA256CallStackHash(*cs1), CalculateSHA256CallStackHash(*cs3))
}

func TestReportEnrichedCallStack_PreservesDistinctContextsForSharedCallID(t *testing.T) {
	const cid = "cid-shared-callid"
	cd := &containerData{
		callStackSymbols: &maps.SafeMap[string, v1beta1.CallStackSymbol]{},
		callStacks:       &maps.SafeMap[string, *v1beta1.IdentifiedCallStack]{},
	}
	cpm := &ContainerProfileManager{
		containers: map[string]*ContainerEntry{
			cid: {data: cd},
		},
	}

	frames := []string{"main.read:42", "main.main:10"}
	cs1, syms1 := containerprofilemanager.BuildEnrichedCallStack("openat", "/etc/hosts", []string{"O_RDONLY", "O_CLOEXEC"}, "", "", frames)
	cs2, syms2 := containerprofilemanager.BuildEnrichedCallStack("openat", "/app/secret.key", []string{"O_RDONLY", "O_CLOEXEC"}, "", "", frames)
	cs3, syms3 := containerprofilemanager.BuildEnrichedCallStack("openat", "/etc/hosts", []string{"O_WRONLY"}, "", "", frames)
	cs1Dup, syms1Dup := containerprofilemanager.BuildEnrichedCallStack("openat", "/etc/hosts", []string{"O_CLOEXEC", "O_RDONLY"}, "", "", frames)

	require.Equal(t, cs1.CallID, cs2.CallID)
	require.Equal(t, cs1.CallID, cs3.CallID)
	require.Equal(t, cs1.CallID, cs1Dup.CallID)

	cpm.ReportEnrichedCallStack(cid, cs1, syms1)
	cpm.ReportEnrichedCallStack(cid, cs2, syms2)
	cpm.ReportEnrichedCallStack(cid, cs3, syms3)
	cpm.ReportEnrichedCallStack(cid, cs1Dup, syms1Dup)

	assert.Len(t, cd.getCallStacks(), 3)
}

func TestReportEnrichedCallStack_RejectedFirstEventKeepsEmptyAndCapsPerCallID(t *testing.T) {
	const cid = "cid-empty-reject"
	cd := &containerData{}
	cpm := &ContainerProfileManager{
		containers: map[string]*ContainerEntry{
			cid: {data: cd},
		},
	}

	cs, _ := containerprofilemanager.BuildEnrichedCallStack("openat", "/etc/hosts", []string{"O_RDONLY"}, "", "", []string{"main.read"})
	require.NotNil(t, cs)
	cpm.ReportEnrichedCallStack(cid, cs, map[string]v1beta1.CallStackSymbol{"": {FunctionName: "bad"}})
	assert.True(t, cd.isEmpty(), "rejected first event must not allocate empty callStack maps")
	assert.Nil(t, cd.callStacks)
	assert.Nil(t, cd.callStackSymbols)

	// Per-CallID pre-flush cap stops unbounded growth in memory.
	for i := range maxPreFlushContextsPerCallID + 20 {
		s, syms := containerprofilemanager.BuildEnrichedCallStack("openat", fmt.Sprintf("/tmp/f-%04d", i), []string{"O_RDONLY"}, "", "", []string{"main.read"})
		cpm.ReportEnrichedCallStack(cid, s, syms)
	}
	assert.Len(t, cd.getCallStacks(), maxPreFlushContextsPerCallID)
}

func TestCalculateSHA256CallStackHash_EmptyContextMatchesNil(t *testing.T) {
	csNil := v1beta1.IdentifiedCallStack{
		CallID: "cs:same",
		CallStack: v1beta1.CallStack{
			Root: v1beta1.CallStackNode{
				Children: []v1beta1.CallStackNode{{Frame: v1beta1.StackFrame{FileID: "sym:1"}}},
			},
		},
	}
	csEmpty := csNil.DeepCopy()
	csEmpty.Context = &v1beta1.CallStackContext{OpenFlags: []string{""}}

	assert.Equal(t, CalculateSHA256CallStackHash(csNil), CalculateSHA256CallStackHash(*csEmpty))
}

type stubOpenStackEvent struct {
	utils.OpenEvent
	path       string
	flags      []string
	frames     []string
	stackCalls int
}

func (e *stubOpenStackEvent) GetPath() string       { return e.path }
func (e *stubOpenStackEvent) GetFlags() []string    { return e.flags }
func (e *stubOpenStackEvent) GetError() int64       { return 0 }
func (e *stubOpenStackEvent) GetUserStackSymbols() []string {
	e.stackCalls++
	return e.frames
}

func TestReportFileOpen_EnrichedCallStackNormalizesProcAndSkipsEmpty(t *testing.T) {
	const cid = "cid-open-enrich"
	cd := &containerData{}
	cpm := &ContainerProfileManager{
		cfg: config.Config{EnableCallStackTracing: true},
		containers: map[string]*ContainerEntry{
			cid: {data: cd},
		},
	}

	frames := []string{"main.readProcStat", "main.main"}
	cpm.ReportFileOpen(cid, &stubOpenStackEvent{path: "/proc/1234/status", flags: []string{"O_RDONLY"}, frames: frames})
	cpm.ReportFileOpen(cid, &stubOpenStackEvent{path: "/proc/5678/status", flags: []string{"O_RDONLY"}, frames: frames})
	stacks := cd.getCallStacks()
	require.Len(t, stacks, 1)
	require.NotNil(t, stacks[0].Context)
	assert.Equal(t, "/proc/⋯/status", stacks[0].Context.Path)

	// Empty path is skipped without calling GetUserStackSymbols.
	emptyEv := &stubOpenStackEvent{path: "", flags: []string{"O_RDONLY"}, frames: frames}
	cpm.ReportFileOpen(cid, emptyEv)
	assert.Equal(t, 0, emptyEv.stackCalls)

	// Untracked (post-learning) container exits before calling GetUserStackSymbols.
	untrackedEv := &stubOpenStackEvent{path: "/etc/hosts", flags: []string{"O_RDONLY"}, frames: frames}
	cpm.ReportFileOpen("cid-untracked", untrackedEv)
	assert.Equal(t, 0, untrackedEv.stackCalls)
}
