package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCallStackConfigDefaultsAndValidation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	require.NoError(t, os.WriteFile(cfgPath, []byte(`{}`), 0o600))

	t.Setenv("CALLSTACKTRACINGENABLED", "")
	t.Setenv("CALLSTACKSYMBOLIZERS", "")

	cfg, err := LoadConfigOptional(dir, true)
	require.NoError(t, err)
	assert.False(t, cfg.EnableCallStackTracing)
	assert.Equal(t, "symtab", cfg.CallStackSymbolizers)

	t.Setenv("CALLSTACKTRACINGENABLED", "true")
	t.Setenv("CALLSTACKSYMBOLIZERS", "debuginfod-cache,symtab")
	cfg, err = LoadConfigOptional(dir, true)
	require.NoError(t, err)
	assert.True(t, cfg.EnableCallStackTracing)
	assert.Equal(t, "debuginfod-cache,symtab", cfg.CallStackSymbolizers)

	t.Setenv("CALLSTACKSYMBOLIZERS", " debuginfod-cache , symtab , debuginfod-cache , ")
	cfg, err = LoadConfigOptional(dir, true)
	require.NoError(t, err)
	assert.Equal(t, "debuginfod-cache,symtab", cfg.CallStackSymbolizers)

	t.Setenv("CALLSTACKSYMBOLIZERS", " auto ")
	cfg, err = LoadConfigOptional(dir, true)
	require.NoError(t, err)
	assert.Equal(t, "auto", cfg.CallStackSymbolizers)

	t.Setenv("CALLSTACKSYMBOLIZERS", "auto,symtab")
	_, err = LoadConfigOptional(dir, true)
	require.ErrorContains(t, err, "cannot be combined")

	t.Setenv("CALLSTACKSYMBOLIZERS", "symtab, auto")
	_, err = LoadConfigOptional(dir, true)
	require.ErrorContains(t, err, "cannot be combined")

	t.Setenv("CALLSTACKSYMBOLIZERS", "unknown-sym")
	_, err = LoadConfigOptional(dir, true)
	require.ErrorContains(t, err, "invalid callStackSymbolizers")

	t.Setenv("CALLSTACKSYMBOLIZERS", "otel-ebpf-profiler")
	_, err = LoadConfigOptional(dir, true)
	require.ErrorContains(t, err, "invalid callStackSymbolizers")

	t.Setenv("CALLSTACKSYMBOLIZERS", " , ")
	_, err = LoadConfigOptional(dir, true)
	require.ErrorContains(t, err, "at least one symbolizer")
}
