package queue

import (
	"testing"

	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSplitProfile_ProjectsCallStackSymbolsPerHalf(t *testing.T) {
	symA := v1beta1.CallStackSymbol{FunctionName: "fnA"}
	symB := v1beta1.CallStackSymbol{FunctionName: "fnB"}
	p := testProfile()
	p.Spec = v1beta1.ContainerProfileSpec{
			IdentifiedCallStacks: []v1beta1.IdentifiedCallStack{
				{
					CallID: "cs:a",
					CallStack: v1beta1.CallStack{
						Root: v1beta1.CallStackNode{
							Children: []v1beta1.CallStackNode{{Frame: v1beta1.StackFrame{FileID: "sym:aaaa"}}},
						},
					},
				},
				{
					CallID: "cs:b",
					CallStack: v1beta1.CallStack{
						Root: v1beta1.CallStackNode{
							Children: []v1beta1.CallStackNode{{Frame: v1beta1.StackFrame{FileID: "sym:bbbb"}}},
						},
					},
				},
			},
			CallStackSymbols: map[string]v1beta1.CallStackSymbol{
				"sym:aaaa": symA,
				"sym:bbbb": symB,
				"sym:dead": {FunctionName: "unreferenced"},
			},
		}

	a, b, ok := splitProfile(p)
	require.True(t, ok)
	assert.Equal(t, map[string]v1beta1.CallStackSymbol{"sym:aaaa": symA}, a.Spec.CallStackSymbols)
	assert.Equal(t, map[string]v1beta1.CallStackSymbol{"sym:bbbb": symB}, b.Spec.CallStackSymbols)

	stitched := stitchChunk(a)
	assert.Empty(t, stitched.Spec.IdentifiedCallStacks)
	assert.Empty(t, stitched.Spec.CallStackSymbols)
}
