package core

import "fmt"

// sprintf is a tiny local alias so tests read cleanly without importing fmt in
// each file.
func sprintf(format string, a ...any) string { return fmt.Sprintf(format, a...) }
