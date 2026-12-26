package datasourceevent

import (
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
)

func TestDatasourceEventGetUserStackSymbols(t *testing.T) {
	evWithStack := &DatasourceEvent{
		EventType: utils.EventType("test_ustack_present"),
		Datasource: &mockDataSource{
			fields: map[string]datasource.FieldAccessor{
				"ustack.symbols": &mockStringFieldAccessor{val: " com.example.Reader.read:42 ; ; com.example.Main.main ; "},
			},
		},
	}
	assert.Equal(t, []string{"com.example.Reader.read:42", "com.example.Main.main"}, evWithStack.GetUserStackSymbols())

	evBlank := &DatasourceEvent{
		EventType: utils.EventType("test_ustack_blank"),
		Datasource: &mockDataSource{
			fields: map[string]datasource.FieldAccessor{
				"ustack.symbols": &mockStringFieldAccessor{val: " ;  ; "},
			},
		},
	}
	assert.Nil(t, evBlank.GetUserStackSymbols())

	evMissing := &DatasourceEvent{
		EventType: utils.EventType("test_ustack_missing"),
		Datasource: &mockDataSource{
			fields: map[string]datasource.FieldAccessor{},
		},
	}
	assert.Nil(t, evMissing.GetUserStackSymbols())

	// Two distinct DatasourceEvents sharing the exact same EventType must not
	// cross-contaminate via global EventType caching (localFieldAccessor isolation).
	evSharedWith := &DatasourceEvent{
		EventType: utils.OpenEventType,
		Datasource: &mockDataSource{
			fields: map[string]datasource.FieldAccessor{
				"ustack.symbols": &mockStringFieldAccessor{val: "main.read;main.main"},
			},
		},
	}
	evSharedWithout := &DatasourceEvent{
		EventType: utils.OpenEventType,
		Datasource: &mockDataSource{
			fields: map[string]datasource.FieldAccessor{},
		},
	}
	assert.Equal(t, []string{"main.read", "main.main"}, evSharedWith.GetUserStackSymbols())
	assert.Nil(t, evSharedWithout.GetUserStackSymbols())
}
