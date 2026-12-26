//go:build linux

package tracers

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	ocihandler "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/oci-handler"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/ustack"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/containerprofilemanager"
	"github.com/stretchr/testify/require"
	orasoci "oras.land/oras-go/v2/content/oci"
)

// TestOpenCallStackLoadedAndSymbolized loads trace_open from tracers.tar with
// ustack.Operator and openGadgetParams (default symtab config), guarding
// against BPF load regressions such as collect_otel_stack triggering
// bpf_core_unreachable() on tracepoint gadgets, and verifying that a live
// Go subprocess's stack frames resolve and pass BuildEnrichedCallStack without
// bare hex addresses.
func TestOpenCallStackLoadedAndSymbolized(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to load the gadget")
	}
	if _, err := os.Stat("../../../../tracers.tar"); os.IsNotExist(err) {
		t.Skip("tracers.tar not present")
	}

	const probeSrc = `package main

import (
	"os"
	"time"
)

//go:noinline
func openCallStackProbeFile(path string) {
	f, err := os.Open(path)
	if err == nil {
		_ = f.Close()
	}
}

func main() {
	path := os.Args[1]
	done := make(chan struct{})
	go func() {
		buf := make([]byte, 1)
		_, _ = os.Stdin.Read(buf)
		close(done)
	}()
	for {
		select {
		case <-done:
			return
		default:
			openCallStackProbeFile(path)
			time.Sleep(50 * time.Millisecond)
		}
	}
}
`
	probeBin := buildStdlibProbe(t, probeSrc)
	store, err := orasoci.NewFromTar(context.Background(), "../../../../tracers.tar")
	require.NoError(t, err)

	probePath := filepath.Join(t.TempDir(), "callstack-probe.txt")
	require.NoError(t, os.WriteFile(probePath, []byte("probe"), 0o600))

	var mu sync.Mutex
	var gotSymbols string
	capture := simple.New("capture-ustack",
		simple.OnInit(func(gadgetCtx operators.GadgetContext) error {
			ds := gadgetCtx.GetDataSources()["open"]
			fname := ds.GetField("fname")
			fpath := ds.GetField("fpath")
			syms := ds.GetField("ustack.symbols")
			require.NotNil(t, syms, "ustack.symbols field must be registered by ustack operator")
			return ds.Subscribe(func(_ datasource.DataSource, data datasource.Data) error {
				fn, _ := fname.String(data)
				fp, _ := fpath.String(data)
				if fn != probePath && fp != probePath {
					return nil
				}
				s, _ := syms.String(data)
				if strings.TrimSpace(s) == "" {
					return nil
				}
				mu.Lock()
				if gotSymbols == "" {
					gotSymbols = s
				}
				mu.Unlock()
				return nil
			}, opPriority)
		}),
		simple.WithPriority(opPriority),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gadgetCtx := gadgetcontext.New(
		ctx,
		openImageName,
		gadgetcontext.WithDataOperators(ocihandler.OciHandler, &ustack.Operator{}, capture),
		gadgetcontext.WithName(openTraceName),
		gadgetcontext.WithOrasReadonlyTarget(store),
	)
	rt := local.New()
	require.NoError(t, rt.Init(nil))

	params := openGadgetParams(config.Config{
		EnableFullPathTracing:  true,
		EnableCallStackTracing: true,
		CallStackSymbolizers:   "symtab",
	})
	done := make(chan error, 1)
	go func() { done <- rt.RunGadget(gadgetCtx, nil, params) }()
	defer func() {
		gadgetCtx.Cancel()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Log("gadget did not stop within 10 s")
		}
	}()

	cmd := exec.Command(probeBin, probePath)
	stdin, err := cmd.StdinPipe()
	require.NoError(t, err)
	require.NoError(t, cmd.Start())
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()

	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			require.NoError(t, err, "trace_open failed to run with ustack/symtab")
			t.Fatal("trace_open exited before capturing probe open event")
		default:
		}
		mu.Lock()
		raw := gotSymbols
		mu.Unlock()
		if raw != "" {
			parts := strings.Split(raw, ";")
			frames := make([]string, 0, len(parts))
			for _, p := range parts {
				if f := strings.TrimSpace(p); f != "" {
					frames = append(frames, f)
				}
			}
			cs, symTable := containerprofilemanager.BuildEnrichedCallStack("openat", probePath, []string{"O_RDONLY"}, "", "", frames)
			require.NotNil(t, cs, "expected BuildEnrichedCallStack to retain resolved Go frames from %q", raw)
			require.NotEmpty(t, symTable)
			var names []string
			for _, v := range symTable {
				require.False(t, strings.HasPrefix(v.FunctionName, "0x") || strings.HasPrefix(v.FunctionName, "0X"),
					"bare hex frame leaked into callStackSymbols: %q", v.FunctionName)
				names = append(names, v.FunctionName)
			}
			joined := strings.Join(names, ", ")
			require.True(t,
				strings.Contains(joined, "main.openCallStackProbeFile") || strings.Contains(joined, "main.main"),
				"expected resolved probe Go symbol in %q", joined,
			)
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("no open event with non-empty ustack.symbols arrived for probe file")
}
