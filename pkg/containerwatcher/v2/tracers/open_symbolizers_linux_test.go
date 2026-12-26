//go:build linux

package tracers

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/symbolizer"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// buildStdlibProbe compiles a tiny stdlib-only Go binary without -s -w so its
// .symtab is intact and its .strtab stays well below IG safeelf's 16 MiB cap.
func buildStdlibProbe(t *testing.T, src string) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go toolchain not found in PATH")
	}
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module probe\n\ngo 1.24\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600))
	out := filepath.Join(dir, "probe")
	cmd := exec.Command(goBin, "build", "-o", out, ".")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	b, err := cmd.CombinedOutput()
	require.NoError(t, err, "building stdlib probe failed: %s", string(b))
	return out
}

func TestOpenSymbolizerBackendsRegistered(t *testing.T) {
	// Verify symtab resolver is registered and resolves a live Go probe PC.
	const probeSrc = `package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
)

//go:noinline
func probeMarker() uintptr {
	pc, _, _, _ := runtime.Caller(0)
	return pc
}

func main() {
	fmt.Printf("0x%x\n", probeMarker())
	_, _ = io.ReadAll(os.Stdin)
}
`
	probeBin := buildStdlibProbe(t, probeSrc)
	cmd := exec.Command(probeBin)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	stdout, err := cmd.StdoutPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()

	line, err := bufio.NewReader(stdout).ReadString('\n')
	require.NoError(t, err)
	pc, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(line), "0x"), 16, 64)
	require.NoError(t, err, "unexpected probe output %q", line)

	childPid := cmd.Process.Pid
	exeInfo, err := os.Stat(filepath.Join("/proc", strconv.Itoa(childPid), "exe"))
	require.NoError(t, err)
	exeStat, ok := exeInfo.Sys().(*syscall.Stat_t)
	require.True(t, ok, "unexpected Stat_t type for child exe")

	pidNsInfo, err := os.Stat("/proc/1/ns/pid")
	require.NoError(t, err)
	pidNsStat, ok := pidNsInfo.Sys().(*syscall.Stat_t)
	require.True(t, ok, "unexpected Stat_t type for /proc/1/ns/pid")

	sym, err := symbolizer.NewSymbolizer(symbolizer.SymbolizerOptions{UseSymtab: true})
	require.NoError(t, err)
	require.NotNil(t, sym)
	defer sym.Close()

	pid := uint32(childPid)
	task := symbolizer.Task{
		Name: "tracers-symtab-probe",
		Tgid: pid,
		PidNumbers: []symbolizer.PidNumbers{
			{Pid: pid, PidNsId: uint32(pidNsStat.Ino)},
		},
		Exe: symbolizer.SymbolTableKey{
			Major:     unix.Major(exeStat.Dev),
			Minor:     unix.Minor(exeStat.Dev),
			Ino:       exeStat.Ino,
			MtimeSec:  exeStat.Mtim.Sec,
			MtimeNsec: uint32(exeStat.Mtim.Nsec),
		},
	}

	res, err := sym.Resolve(task, []symbolizer.StackItemQuery{{Addr: pc}})
	require.NoError(t, err)
	require.Len(t, res, 1, "expected symtab resolver to be registered and return 1 result")
	require.True(t, res[0].Found, "expected symtab to resolve live probe function PC 0x%x", pc)
	require.Equal(t, "main.probeMarker", res[0].Symbol)

	// Verify debuginfod-cache resolver is registered (Resolve returns nil if len(resolvers) == 0).
	dsym, err := symbolizer.NewSymbolizer(symbolizer.SymbolizerOptions{
		UseDebugInfodCache:  true,
		DebuginfodCachePath: t.TempDir(),
	})
	require.NoError(t, err)
	require.NotNil(t, dsym)
	defer dsym.Close()

	dres, err := dsym.Resolve(symbolizer.Task{}, []symbolizer.StackItemQuery{{Addr: 0x1234}})
	require.NoError(t, err)
	require.Len(t, dres, 1, "expected debuginfod-cache resolver to be registered and return 1 result")
}
