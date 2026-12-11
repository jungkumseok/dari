package proto

import "fmt"

// MaxNameLength is the longest tunnel name.
const MaxNameLength = 40

var reserved = map[string]bool{
	"www":       true,
	"admin":     true,
	"api":       true,
	"dashboard": true,
}

// CheckName reports whether name may be used as a tunnel name: 1 to 40
// lowercase letters, digits and hyphens, with no hyphen at either end, and
// not reserved.
func CheckName(name string) error {
	if len(name) == 0 || len(name) > MaxNameLength {
		return fmt.Errorf("%q must be 1 to %d characters long", name, MaxNameLength)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '-':
			if i == 0 || i == len(name)-1 {
				return fmt.Errorf("%q can't start or end with a hyphen", name)
			}
		default:
			return fmt.Errorf("%q can only use lowercase letters, digits and hyphens", name)
		}
	}
	if reserved[name] {
		return fmt.Errorf("%q is reserved", name)
	}
	return nil
}
