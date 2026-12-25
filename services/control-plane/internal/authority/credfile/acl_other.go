//go:build !linux

package credfile

import (
	"errors"
	"os"
)

// errNotLinux is ACLOnlyOwner's refusal off Linux, where a file's ACL cannot
// be read from its descriptor. The text is the account authority's, the
// first reader of these files, so its refusals there read as they always have.
var errNotLinux = errors.New("the account authority runs only on Linux")

// ACLOnlyOwner refuses every file off Linux: an ACL that cannot be read
// cannot be judged, so no credential is read there.
func ACLOnlyOwner(*os.File, uint32) error { return errNotLinux }

// readACL refuses off Linux for the same reason.
func readACL(*os.File) ([]byte, error) { return nil, errNotLinux }
