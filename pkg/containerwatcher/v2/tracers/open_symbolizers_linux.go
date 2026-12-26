//go:build linux

package tracers

// Register Inspektor Gadget's ustack symbolizer backends supported by
// trace_open (symtab and debuginfod-cache). OTel eBPF profiler registration
// is deferred until kubescape/inspektor-gadget supports tracepoint OTel
// trampolines (otel_tc_tp) and trace_open is rebuilt against it.
import (
	_ "github.com/inspektor-gadget/inspektor-gadget/pkg/symbolizer/debuginfod"
	_ "github.com/inspektor-gadget/inspektor-gadget/pkg/symbolizer/symtab"
)
