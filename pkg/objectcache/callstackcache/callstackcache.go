package callstackcache

import (
	"strings"

	"github.com/dghubble/trie"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
)

// BidirectionalNode extends the call stack node with parent reference
type BidirectionalNode struct {
	Frame    v1beta1.StackFrame
	Parent   *BidirectionalNode
	Children []*BidirectionalNode
}

// CallStackSearchTree provides efficient searching and comparison of call stacks
type CallStackSearchTree struct {
	// Store forward paths in trie for prefix matching
	ForwardTrie *trie.PathTrie
	// Store complete paths mapped by CallID for quick lookup
	PathsByCallID map[v1beta1.CallID][][]v1beta1.StackFrame
	// Store root nodes for bidirectional traversal
	Roots map[v1beta1.CallID]*BidirectionalNode
}

func NewCallStackSearchTree() *CallStackSearchTree {
	return &CallStackSearchTree{
		ForwardTrie:   trie.NewPathTrie(),
		PathsByCallID: make(map[v1beta1.CallID][][]v1beta1.StackFrame),
		Roots:         make(map[v1beta1.CallID]*BidirectionalNode),
	}
}

// AddCallStack adds a new identified call stack to the search tree.
// When stack.CallID already exists (for example, multiple IdentifiedCallStack
// entries sharing a CallID under distinct Contexts), any new frame paths are
// merged into the existing tree instead of being dropped.
func (t *CallStackSearchTree) AddCallStack(stack v1beta1.IdentifiedCallStack) {
	// Get all paths from the call stack
	paths := getCallStackPaths(stack.CallStack)
	if len(paths) == 0 {
		return
	}

	root, exists := t.Roots[stack.CallID]
	startIdx := 0
	if !exists {
		firstFrames := convertNodesToFrames(paths[0])
		root = t.buildBidirectionalTree(firstFrames)
		t.Roots[stack.CallID] = root
		t.PathsByCallID[stack.CallID] = [][]v1beta1.StackFrame{firstFrames}
		t.ForwardTrie.Put(pathToKey(firstFrames), firstFrames)
		startIdx = 1
	}

	// Process remaining paths (or all paths when merging into an existing CallID).
	for i := startIdx; i < len(paths); i++ {
		frames := convertNodesToFrames(paths[i])
		key := pathToKey(frames)
		if existing := t.ForwardTrie.Get(key); existing != nil && framesSlicesEqual(existing.([]v1beta1.StackFrame), frames) {
			continue
		}

		// Add to paths by CallID and trie
		t.PathsByCallID[stack.CallID] = append(t.PathsByCallID[stack.CallID], frames)
		t.ForwardTrie.Put(key, frames)

		// Merge into bidirectional tree
		current := root
		jStart := 1
		if !framesEqual(current.Frame, frames[0]) {
			jStart = 0
		}
		for j := jStart; j < len(frames); j++ {
			frame := frames[j]

			var found *BidirectionalNode
			for _, child := range current.Children {
				if framesEqual(child.Frame, frame) {
					found = child
					break
				}
			}

			if found == nil {
				newNode := &BidirectionalNode{
					Frame:    frame,
					Parent:   current,
					Children: make([]*BidirectionalNode, 0),
				}
				current.Children = append(current.Children, newNode)
				current = newNode
			} else {
				current = found
			}
		}
	}
}

func framesSlicesEqual(a, b []v1beta1.StackFrame) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !framesEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}

// buildBidirectionalTree creates a tree with parent references
func (t *CallStackSearchTree) buildBidirectionalTree(frames []v1beta1.StackFrame) *BidirectionalNode {
	if len(frames) == 0 {
		return nil
	}

	root := &BidirectionalNode{
		Frame:    frames[0],
		Children: make([]*BidirectionalNode, 0),
	}

	current := root
	for i := 1; i < len(frames); i++ {
		node := &BidirectionalNode{
			Frame:    frames[i],
			Parent:   current,
			Children: make([]*BidirectionalNode, 0),
		}
		current.Children = append(current.Children, node)
		current = node
	}

	return root
}

// getCallStackPaths returns all complete paths in a call stack
func getCallStackPaths(cs v1beta1.CallStack) [][]v1beta1.CallStackNode {
	var paths [][]v1beta1.CallStackNode
	var traverse func(node v1beta1.CallStackNode, currentPath []v1beta1.CallStackNode)

	traverse = func(node v1beta1.CallStackNode, currentPath []v1beta1.CallStackNode) {
		path := append([]v1beta1.CallStackNode{}, currentPath...)
		path = append(path, node)

		if len(node.Children) == 0 {
			paths = append(paths, path)
			return
		}
		for _, child := range node.Children {
			traverse(child, path)
		}
	}

	if isEmptyFrame(cs.Root.Frame) {
		for _, child := range cs.Root.Children {
			traverse(child, nil)
		}
	} else {
		traverse(cs.Root, nil)
	}

	return paths
}

// isEmptyFrame checks if a StackFrame is empty
func isEmptyFrame(frame v1beta1.StackFrame) bool {
	return frame.FileID == "" && frame.Lineno == ""
}

// Helper functions
func pathToKey(frames []v1beta1.StackFrame) string {
	parts := make([]string, len(frames))
	for i, frame := range frames {
		parts[i] = frameKey(frame)
	}
	return strings.Join(parts, "/")
}

// frameKey returns a unique key for a stack frame
func frameKey(frame v1beta1.StackFrame) string {
	return frame.FileID + ":" + frame.Lineno
}

// framesEqual checks if two call stacks are equal
func framesEqual(a, b v1beta1.StackFrame) bool {
	return a.FileID == b.FileID && a.Lineno == b.Lineno
}

// Add after existing helper functions
func convertNodesToFrames(nodes []v1beta1.CallStackNode) []v1beta1.StackFrame {
	frames := make([]v1beta1.StackFrame, len(nodes))
	for i, node := range nodes {
		frames[i] = node.Frame
	}
	return frames
}
