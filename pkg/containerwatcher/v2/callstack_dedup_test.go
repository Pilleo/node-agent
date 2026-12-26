package containerwatcher

import (
	"testing"

	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
)

type mockOpenEventWithStack struct {
	utils.OpenEvent
	path     string
	flagsRaw uint32
	pid      uint32
	mntns    uint64
	frames   []string
}

func (m *mockOpenEventWithStack) GetEventType() utils.EventType { return utils.OpenEventType }
func (m *mockOpenEventWithStack) GetPath() string               { return m.path }
func (m *mockOpenEventWithStack) GetFlags() []string            { return []string{"O_RDONLY"} }
func (m *mockOpenEventWithStack) GetFlagsRaw() uint32           { return m.flagsRaw }
func (m *mockOpenEventWithStack) GetPID() uint32                { return m.pid }
func (m *mockOpenEventWithStack) GetMountNsID() uint64          { return m.mntns }
func (m *mockOpenEventWithStack) GetUserStackSymbols() []string { return m.frames }

func TestComputeEventDedupKey_SeparatesDistinctCallStacksWhenEnabled(t *testing.T) {
	evA := &events.EnrichedEvent{
		MountNamespaceID: 42,
		Event: &mockOpenEventWithStack{
			path:     "/etc/hosts",
			flagsRaw: 0,
			pid:      100,
			mntns:    42,
			frames:   []string{"os.ReadFile", "main.readOrderConfigA", "main.main"},
		},
	}
	evB := &events.EnrichedEvent{
		MountNamespaceID: 42,
		Event: &mockOpenEventWithStack{
			path:     "/etc/hosts",
			flagsRaw: 0,
			pid:      100,
			mntns:    42,
			frames:   []string{"os.ReadFile", "main.readOrderConfigB", "main.main"},
		},
	}

	// Disabled: identical dedup key (zero behavior change).
	kOffA, _, okOffA := computeEventDedupKey(evA, false)
	kOffB, _, okOffB := computeEventDedupKey(evB, false)
	assert.True(t, okOffA && okOffB)
	assert.Equal(t, kOffA, kOffB)

	// Enabled: distinct dedup keys so caller B is not dropped.
	kOnA, _, okOnA := computeEventDedupKey(evA, true)
	kOnB, _, okOnB := computeEventDedupKey(evB, true)
	assert.True(t, okOnA && okOnB)
	assert.NotEqual(t, kOnA, kOnB)
}
