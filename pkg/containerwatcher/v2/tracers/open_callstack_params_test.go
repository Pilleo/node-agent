package tracers

import (
	"context"
	"os"
	"testing"

	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	ocihandler "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/oci-handler"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/ustack"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	orasoci "oras.land/oras-go/v2/content/oci"
)

func TestOpenGadgetParams_CallStackTracing(t *testing.T) {
	disabled := openGadgetParams(config.Config{EnableFullPathTracing: true, EnableApplicationProfile: true})
	assert.Equal(t, "true", disabled["operator.oci.ebpf.paths"])
	assert.NotContains(t, disabled, "operator.oci.ebpf.collect_ustack")
	assert.NotContains(t, disabled, "operator.oci.ebpf.collect_otel_stack")
	assert.NotContains(t, disabled, "operator.ustack.symbolizers")

	// Runtime-detection-only deployments (EnableApplicationProfile=false) must NOT attach ustack.
	runtimeOnly := openGadgetParams(config.Config{
		EnableFullPathTracing:    true,
		EnableRuntimeDetection:   true,
		EnableApplicationProfile: false,
		EnableCallStackTracing:   true,
		CallStackSymbolizers:     "symtab",
	})
	assert.NotContains(t, runtimeOnly, "operator.oci.ebpf.collect_ustack")
	assert.NotContains(t, runtimeOnly, "operator.ustack.symbolizers")

	defaultSym := openGadgetParams(config.Config{
		EnableFullPathTracing:    true,
		EnableApplicationProfile: true,
		EnableCallStackTracing:   true,
		CallStackSymbolizers:     "symtab",
	})
	assert.Equal(t, "true", defaultSym["operator.oci.ebpf.collect_ustack"])
	assert.NotContains(t, defaultSym, "operator.oci.ebpf.collect_otel_stack")
	assert.Equal(t, "symtab", defaultSym["operator.ustack.symbolizers"])

	enabled := openGadgetParams(config.Config{
		EnableFullPathTracing:    true,
		EnableApplicationProfile: true,
		EnableCallStackTracing:   true,
		CallStackSymbolizers:     " debuginfod-cache , symtab , symtab , ",
	})
	assert.Equal(t, "true", enabled["operator.oci.ebpf.collect_ustack"])
	assert.NotContains(t, enabled, "operator.oci.ebpf.collect_otel_stack")
	assert.Equal(t, "debuginfod-cache,symtab", enabled["operator.ustack.symbolizers"])

	fallback := openGadgetParams(config.Config{
		EnableApplicationProfile: true,
		EnableCallStackTracing:   true,
		CallStackSymbolizers:     " , ",
	})
	assert.Equal(t, "true", fallback["operator.oci.ebpf.collect_ustack"])
	assert.NotContains(t, fallback, "operator.oci.ebpf.collect_otel_stack")
	assert.Equal(t, "symtab", fallback["operator.ustack.symbolizers"])

	autoOnly := openGadgetParams(config.Config{
		EnableApplicationProfile: true,
		EnableCallStackTracing:   true,
		CallStackSymbolizers:     " auto ",
	})
	assert.Equal(t, "true", autoOnly["operator.oci.ebpf.collect_ustack"])
	assert.NotContains(t, autoOnly, "operator.oci.ebpf.collect_otel_stack")
	assert.Equal(t, "auto", autoOnly["operator.ustack.symbolizers"])

	autoCombined := openGadgetParams(config.Config{
		EnableApplicationProfile: true,
		EnableCallStackTracing:   true,
		CallStackSymbolizers:     "auto,symtab",
	})
	assert.Equal(t, "true", autoCombined["operator.oci.ebpf.collect_ustack"])
	assert.NotContains(t, autoCombined, "operator.oci.ebpf.collect_otel_stack")
	assert.Equal(t, "symtab", autoCombined["operator.ustack.symbolizers"])
}

func TestOpenUstackOperatorInstantiateNormalizedSymbolizers(t *testing.T) {
	params := openGadgetParams(config.Config{
		EnableApplicationProfile: true,
		EnableCallStackTracing:   true,
		CallStackSymbolizers:     " debuginfod-cache , symtab , ",
	})

	// Always verify ustack.Operator accepts the normalized symbolizers param
	// without failing on whitespace or empty tokens (even when tracers.tar is absent).
	bareCtx := gadgetcontext.New(
		context.Background(),
		openImageName,
		gadgetcontext.WithDataOperators(&ustack.Operator{}),
		gadgetcontext.WithName(openTraceName),
	)
	ustackOp := &ustack.Operator{}
	inst, err := ustackOp.InstantiateDataOperator(bareCtx, api.ParamValues{
		"symbolizers": params["operator.ustack.symbolizers"],
	})
	require.NoError(t, err)
	if inst != nil {
		defer inst.Close(bareCtx)
	}

	autoInst, err := ustackOp.InstantiateDataOperator(bareCtx, api.ParamValues{
		"symbolizers": openGadgetParams(config.Config{
			EnableCallStackTracing: true,
			CallStackSymbolizers:   " auto ",
		})["operator.ustack.symbolizers"],
	})
	require.NoError(t, err)
	if autoInst != nil {
		defer autoInst.Close(bareCtx)
	}

	if _, err := os.Stat("../../../../tracers.tar"); os.IsNotExist(err) {
		t.Skip("tracers.tar not present; bare ustack.Operator instantiation check passed")
	}

	ociStore, err := orasoci.NewFromTar(context.Background(), "../../../../tracers.tar")
	require.NoError(t, err)

	gadgetCtx := gadgetcontext.New(
		context.Background(),
		openImageName,
		gadgetcontext.WithDataOperators(ocihandler.OciHandler, &ustack.Operator{}),
		gadgetcontext.WithName(openTraceName),
		gadgetcontext.WithOrasReadonlyTarget(ociStore),
	)

	ociOp, err := ocihandler.OciHandler.InstantiateDataOperator(gadgetCtx, api.ParamValues{
		"validate-metadata": "true",
		"pull":              "missing",
		"annotate":          "",
	})
	require.NoError(t, err)
	defer ociOp.Close(gadgetCtx)

	inst, err = ustackOp.InstantiateDataOperator(gadgetCtx, api.ParamValues{
		"symbolizers": params["operator.ustack.symbolizers"],
	})
	require.NoError(t, err)
	if inst != nil {
		defer inst.Close(gadgetCtx)
	}
}
